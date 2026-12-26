package toolgw

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/baoauth"
	"github.com/laenenai/agent-runtime/internal/controls"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/toolauth"
)

// These are the §12f typ values. TODO(T1): use toolauth.TypTool and
// toolauth.TypToolList once the toolauth change has merged.
const (
	typTool     = "runtime-tool+jwt"
	typToolList = "runtime-tool-list+jwt"
)

// capTools is the issuer capability naming an app's own MCP tool endpoint.
// TODO(T4): use appauth.CapTools once the capability lands in internal/appauth.
const capTools appauth.Capability = "tools"

// Config is the gateway's wiring.
type Config struct {
	// JWKSURL is the runtime's key set.
	JWKSURL string
	// GatewayAudience is the aud of the local-view tools/list token.
	GatewayAudience string
	// Registry is the KV-backed issuer registry.
	Registry *appauth.Registry
	// Controls is the operator kill-switch watcher.
	Controls *controls.Watcher
	// AllowLocal (dev only) lets upstreams resolve to loopback and link-local.
	AllowLocal bool
	// MaxRequestBytes caps an incoming MCP request body.
	MaxRequestBytes int64
	// StaleAfter is how long a watch may be disconnected before the gateway
	// reports not ready. Zero means the design's 10 s.
	StaleAfter time.Duration
	// Production drops provider records marked dev: true on read.
	Production bool
	// OpenBaoAddress, OpenBaoTokenSource and OpenBaoMount configure reads under
	// the toolgw/providers/* logical prefix. OpenBaoToken remains the static
	// compatibility form.
	OpenBaoAddress     string
	OpenBaoToken       string
	OpenBaoTokenSource baoauth.TokenSource
	OpenBaoMount       string
	// Now returns the current time. Tests inject a clock; nil means time.Now.
	Now func() time.Time
}

// Gateway is the tool gateway.
type Gateway struct {
	cfg       Config
	providers *ProviderSet
	transport http.RoundTripper
	secrets   *secretCache
	oauth     *oauthCache

	vmu       sync.Mutex
	verifiers map[string]*toolauth.ToolVerifier
}

// New starts the gateway's watchers. The providers bucket must exist.
func New(ctx context.Context, js jetstream.JetStream, cfg Config) (*Gateway, error) {
	if cfg.JWKSURL == "" || cfg.Registry == nil || cfg.Controls == nil {
		return nil, errors.New("toolgw: JWKSURL, Registry and Controls are required")
	}
	if cfg.GatewayAudience == "" {
		cfg.GatewayAudience = "toolgw"
	}
	if cfg.MaxRequestBytes <= 0 {
		cfg.MaxRequestBytes = 1 << 20
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	secrets, err := newSecretCache(secretCacheConfig{
		Address: cfg.OpenBaoAddress, Token: cfg.OpenBaoToken, TokenSource: cfg.OpenBaoTokenSource, Mount: cfg.OpenBaoMount,
	}, now)
	if err != nil {
		return nil, err
	}
	g := &Gateway{
		cfg:       cfg,
		transport: newUpstreamTransport(cfg.AllowLocal),
		secrets:   secrets,
		oauth:     newOAuthCache(now),
		verifiers: map[string]*toolauth.ToolVerifier{},
	}
	ps, err := WatchProviders(ctx, js, nil, cfg.Production)
	if err != nil {
		return nil, err
	}
	g.providers = ps
	return g, nil
}

// view kinds.
const (
	viewUnknown = iota
	viewLocalList
	viewLocalProvider
	viewAppList
	viewApp
	viewAppProvider
)

// principal is one verified request.
type principal struct {
	claims   toolauth.ToolClaims
	view     int
	iss      string // app views
	appName  string // registry name for grants and telemetry
	appKey   string // "local" or ap_...
	appEP    appauth.Endpoint
	issDev   bool
	provider string // selected provider for provider views
	raw      string
	agentCtx string
	idem     string
	method   string
	tool     string // tools/call wire name
	typ      string
}

type principalKey struct{}

// Handler returns the MCP endpoint.
func (g *Gateway) Handler() http.Handler {
	mcpHandler := mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server {
		p, _ := r.Context().Value(principalKey{}).(*principal)
		if p == nil {
			return nil
		}
		return g.serverFor(r.Context(), p)
	}, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !g.Ready() {
			http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
			return
		}
		p, status := g.authenticate(r)
		if status != 0 {
			// No detail: which check failed is not the caller's business.
			http.Error(w, http.StatusText(status), status)
			return
		}
		mcpHandler.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalKey{}, p)))
	})
}

// verifiedToken is a tool token after signature and claim verification.
type verifiedToken struct {
	claims toolauth.ToolClaims
	typ    string
	app    string
}

// verify checks raw against the verifier selected by its unverified aud, then
// reads the protected typ and app claim from the now-verified token.
func (g *Gateway) verify(ctx context.Context, raw string) (verifiedToken, bool) {
	for _, aud := range peekAudiences(raw) {
		claims, err := g.verifier(aud).Verify(ctx, raw)
		if err != nil {
			continue
		}
		typ, app, ok := inspectVerified(raw)
		if !ok {
			continue
		}
		return verifiedToken{claims: claims, typ: typ, app: app}, true
	}
	return verifiedToken{}, false
}

// inspectVerified reads the protected typ header and app claim from a token
// whose signature toolauth has already verified. Reading them from raw is safe
// only after that verification succeeds.
func inspectVerified(raw string) (typ, app string, ok bool) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return "", "", false
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", "", false
	}
	var header struct {
		Typ string `json:"typ"`
	}
	if json.Unmarshal(headerBytes, &header) != nil {
		return "", "", false
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", "", false
	}
	var payload struct {
		App string `json:"app"`
	}
	if json.Unmarshal(payloadBytes, &payload) != nil {
		return "", "", false
	}
	return header.Typ, payload.App, true
}

func (g *Gateway) verifier(aud string) *toolauth.ToolVerifier {
	g.vmu.Lock()
	defer g.vmu.Unlock()
	v, ok := g.verifiers[aud]
	if !ok {
		v = toolauth.NewToolVerifier(g.cfg.JWKSURL, aud)
		g.verifiers[aud] = v
	}
	return v
}

// peekAudiences reads aud from an unverified token. It only selects the
// verifier; Verify checks signature, aud and everything else.
func peekAudiences(raw string) []string {
	signed, err := jose.ParseSignedCompact(raw, []jose.SignatureAlgorithm{jose.EdDSA})
	if err != nil {
		return nil
	}
	var c struct {
		Aud json.RawMessage `json:"aud"`
	}
	if json.Unmarshal(signed.UnsafePayloadWithoutVerification(), &c) != nil {
		return nil
	}
	var one string
	if json.Unmarshal(c.Aud, &one) == nil {
		return []string{one}
	}
	var many []string
	if json.Unmarshal(c.Aud, &many) == nil && len(many) <= 4 {
		return many
	}
	return nil
}

func bearer(h string) (string, bool) {
	const prefix = "Bearer "
	if len(h) <= len(prefix) || !strings.EqualFold(h[:len(prefix)], prefix) {
		return "", false
	}
	token := strings.TrimSpace(h[len(prefix):])
	return token, token != ""
}

func printable(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// authenticate verifies the token, resolves the view from the verified app
// claim and the aud, and checks the scope against the JSON-RPC method. It
// returns 0 when the request may proceed.
func (g *Gateway) authenticate(r *http.Request) (*principal, int) {
	if r.Method != http.MethodPost {
		return nil, http.StatusMethodNotAllowed
	}
	raw, ok := bearer(r.Header.Get("Authorization"))
	if !ok {
		return nil, http.StatusUnauthorized
	}
	verified, ok := g.verify(r.Context(), raw)
	if !ok {
		return nil, http.StatusUnauthorized
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, g.cfg.MaxRequestBytes+1))
	if err != nil || int64(len(body)) > g.cfg.MaxRequestBytes {
		return nil, http.StatusRequestEntityTooLarge
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	var msg struct {
		Method string `json:"method"`
		Params struct {
			Name string `json:"name"`
		} `json:"params"`
	}
	if json.Unmarshal(body, &msg) != nil {
		return nil, http.StatusBadRequest
	}

	p := &principal{
		raw:    raw,
		claims: verified.claims,
		typ:    verified.typ,
		appKey: verified.app,
		method: msg.Method,
	}
	// TODO(T1): current toolauth does not yet require or verify typ. Until it
	// does, a token with no app claim (what toolauth.Signer.Mint produces today)
	// is accepted without typ; any token carrying the §12f app claim must also
	// carry the matching typ.
	if verified.app != "" && p.typ == "" {
		return nil, http.StatusUnauthorized
	}
	if p.typ != "" && p.typ != typTool && p.typ != typToolList {
		return nil, http.StatusUnauthorized
	}
	if p.appKey == "" {
		p.appKey = LocalApp
	}
	switch msg.Method {
	case "tools/list":
		if p.typ != "" && p.typ != typToolList {
			return nil, http.StatusUnauthorized
		}
	case "tools/call":
		if p.typ != "" && p.typ != typTool {
			return nil, http.StatusUnauthorized
		}
	}

	if status := g.resolveView(r.Context(), p); status != 0 {
		return nil, status
	}

	switch msg.Method {
	case "tools/list":
		if p.claims.Scope != "tools/list" || !p.listAllowed() {
			return nil, http.StatusForbidden
		}
	case "tools/call":
		if p.claims.Scope == "tools/list" {
			return nil, http.StatusForbidden
		}
		t, ok := g.resolveCall(p, msg.Params.Name)
		if !ok || p.claims.Scope != t.upstream {
			return nil, http.StatusForbidden
		}
		p.tool = msg.Params.Name
	case "initialize", "notifications/initialized", "ping":
	default:
		return nil, http.StatusForbidden
	}

	if v := r.Header.Get(HeaderAgentContext); v != "" && len(v) <= maxAgentContext && printable(v) {
		p.agentCtx = v
	}
	if v := r.Header.Get("Idempotency-Key"); len(v) <= 256 && printable(v) {
		p.idem = v
	}
	return p, 0
}

// resolveView maps the verified app claim and aud to a view. The unverified aud
// only selected the verifier; the verified claims decide the app and provider.
func (g *Gateway) resolveView(ctx context.Context, p *principal) int {
	aud := p.claims.Target
	if p.appKey == LocalApp {
		if aud == g.cfg.GatewayAudience {
			p.view = viewLocalList
			return 0
		}
		if prov, ok := g.providers.Get(aud); ok {
			p.view = viewLocalProvider
			p.provider = prov.Name
			return 0
		}
		return http.StatusUnauthorized
	}
	if _, err := tenancy.ParseIssuerKey(p.appKey); err != nil {
		return http.StatusUnauthorized
	}
	issuer, ok := g.issuerForApp(ctx, p.appKey)
	if !ok {
		return http.StatusUnauthorized
	}
	p.iss = issuer.Iss
	p.appName = issuer.Name
	p.issDev = issuer.Dev
	if aud == g.cfg.GatewayAudience {
		p.view = viewAppList
		return 0
	}
	if ep, ok := issuer.Endpoint(capTools); ok && ep.Audience == aud {
		p.view = viewApp
		p.appEP = ep
		return 0
	}
	if prov, ok := g.providers.Get(aud); ok {
		p.view = viewAppProvider
		p.provider = prov.Name
		return 0
	}
	return http.StatusUnauthorized
}

// issuerForApp resolves an app key to the current issuer entry. It reads the
// entry authoritatively with Registry.Current before trusting its endpoint.
func (g *Gateway) issuerForApp(ctx context.Context, key string) (appauth.Issuer, bool) {
	for _, iss := range g.cfg.Registry.Issuers() {
		if tenancy.IssuerKeyFor(iss.Iss).String() != key {
			continue
		}
		current, err := g.cfg.Registry.Current(ctx, iss.Iss)
		if err != nil {
			return appauth.Issuer{}, false
		}
		if tenancy.IssuerKeyFor(current.Iss).String() != key {
			return appauth.Issuer{}, false
		}
		return current, true
	}
	return appauth.Issuer{}, false
}

func (p *principal) listAllowed() bool {
	switch p.view {
	case viewLocalList, viewAppList, viewApp:
		return true
	default:
		return false
	}
}

// target is one resolved tool.
type target struct {
	exposed   string
	qualified string
	upstream  string
	provider  *Provider
}

// resolveCall maps an exposed wire name to its upstream in p's view.
func (g *Gateway) resolveCall(p *principal, exposed string) (target, bool) {
	prefix, tool, ok := SplitWireName(exposed)
	if !ok {
		return target{}, false
	}
	qualified, ok := QualifiedName(exposed)
	if !ok {
		return target{}, false
	}
	switch p.view {
	case viewLocalProvider:
		if prefix != p.provider {
			return target{}, false
		}
		prov, ok := g.providers.Get(prefix)
		if !ok || !prov.granted(LocalApp, p.claims.Tenant) || !prov.exposes(tool) {
			return target{}, false
		}
		return target{exposed: exposed, qualified: qualified, upstream: tool, provider: &prov}, true
	case viewAppProvider:
		if prefix != p.provider {
			return target{}, false
		}
		prov, ok := g.providers.Get(prefix)
		if !ok || !prov.granted(p.appName, p.claims.Tenant) || !prov.exposes(tool) {
			return target{}, false
		}
		return target{exposed: exposed, qualified: qualified, upstream: tool, provider: &prov}, true
	case viewApp:
		if prefix == "app" {
			if p.appEP.URL == "" {
				return target{}, false
			}
			return target{exposed: exposed, qualified: qualified, upstream: tool}, true
		}
		prov, ok := g.providers.Get(prefix)
		if !ok || !prov.granted(p.appName, p.claims.Tenant) || !prov.exposes(tool) {
			return target{}, false
		}
		return target{exposed: exposed, qualified: qualified, upstream: tool, provider: &prov}, true
	default:
		return target{}, false
	}
}

// serverFor builds the per-request MCP server: for tools/call only the called
// tool, for tools/list the whole view.
func (g *Gateway) serverFor(ctx context.Context, p *principal) *mcp.Server {
	srv := mcp.NewServer(&mcp.Implementation{Name: "toolgw", Version: "0.2.0"}, &mcp.ServerOptions{
		Capabilities: &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{}},
	})
	switch p.method {
	case "tools/call":
		t, ok := g.resolveCall(p, p.tool)
		if !ok {
			return srv
		}
		srv.AddTool(&mcp.Tool{Name: t.exposed, InputSchema: map[string]any{"type": "object"}}, g.callHandler(p, t))
	case "tools/list":
		for _, item := range g.listView(ctx, p) {
			srv.AddTool(item.tool, g.callHandler(p, item.target))
		}
	}
	return srv
}

type listed struct {
	tool   *mcp.Tool
	target target
}

// listView assembles the view's catalogue. An upstream that cannot be listed
// contributes nothing; the rest of the view still lists.
func (g *Gateway) listView(ctx context.Context, p *principal) []listed {
	var out []listed
	if p.view == viewApp && p.appEP.URL != "" {
		tools, err := g.catalogue(ctx, nil, p.appEP.URL, g.appHeaders(p), defaultTimeout, defaultMaxResponseBytes, p.issDev)
		if err == nil {
			for _, t := range tools {
				if !toolNamePattern.MatchString(t.Name) {
					continue
				}
				wire, ok := WireName("app/" + t.Name)
				if !ok {
					continue
				}
				qualified, _ := QualifiedName(wire)
				cp := *t
				cp.Name = wire
				out = append(out, listed{
					tool:   &cp,
					target: target{exposed: wire, qualified: qualified, upstream: t.Name},
				})
			}
		}
	}
	grantApp := LocalApp
	if p.view != viewLocalList {
		grantApp = p.appName
	}
	for _, prov := range g.providers.All() {
		if !prov.granted(grantApp, p.claims.Tenant) {
			continue
		}
		h, base, err := g.providerHeaders(ctx, p, prov, false)
		if err != nil {
			continue
		}
		tools, err := g.catalogue(ctx, base, prov.Endpoint, h, prov.timeout(), prov.responseCap(), prov.Dev)
		if err != nil {
			continue
		}
		for _, t := range tools {
			if !toolNamePattern.MatchString(t.Name) || !prov.exposes(t.Name) {
				continue
			}
			wire, ok := WireName(prov.Name + "/" + t.Name)
			if !ok {
				continue
			}
			qualified, _ := QualifiedName(wire)
			cp := *t
			cp.Name = wire
			cp.Annotations = annotations(prov.policy(t.Name))
			pc := prov
			out = append(out, listed{
				tool: &cp,
				target: target{
					exposed: wire, qualified: qualified, upstream: t.Name, provider: &pc,
				},
			})
		}
	}
	return out
}

// catalogue returns an upstream's tools/list without caching. TODO(T4): add the
// per-(provider, generation) cache and invalidation.
func (g *Gateway) catalogue(ctx context.Context, base http.RoundTripper, endpoint string, h callHeaders, timeout time.Duration, capBytes int64, allowHTTP bool) ([]*mcp.Tool, error) {
	if err := checkEndpoint(endpoint, allowHTTP); err != nil {
		return nil, err
	}
	if base == nil {
		base = g.transport
	}
	defer closeOwnedTransport(base, g.transport)()
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	sess, _, err := connect(callCtx, base, endpoint, h, timeout, capBytes)
	if err != nil {
		return nil, err
	}
	defer func() { _ = sess.Close() }()
	return listAll(callCtx, sess)
}

func closeOwnedTransport(base, shared http.RoundTripper) func() {
	if base == nil || base == shared {
		return func() {}
	}
	if tr, ok := base.(*http.Transport); ok {
		return tr.CloseIdleConnections
	}
	return func() {}
}

// appHeaders forwards the runtime token unchanged to an app's tools endpoint.
func (g *Gateway) appHeaders(p *principal) callHeaders {
	return callHeaders{authorization: "Bearer " + p.raw, agentContext: p.agentCtx, idempotency: p.idem}
}

func errorResult(text string) *mcp.CallToolResult {
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: text}}}
}

// callHandler forwards one tools/call upstream.
func (g *Gateway) callHandler(p *principal, t target) mcp.ToolHandler {
	return func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		endpoint := p.appEP.URL
		h := g.appHeaders(p)
		var base http.RoundTripper
		timeout, capBytes := defaultTimeout, int64(defaultMaxResponseBytes)
		allowHTTP := p.issDev
		if t.provider != nil {
			var err error
			if h, base, err = g.providerHeaders(ctx, p, *t.provider, true); err != nil {
				return errorResult("tool credential unavailable"), nil
			}
			endpoint = t.provider.Endpoint
			timeout, capBytes = t.provider.timeout(), t.provider.responseCap()
			allowHTTP = t.provider.Dev
		}
		if err := checkEndpoint(endpoint, allowHTTP); err != nil {
			return errorResult(upstreamMessage("upstream_error")), nil
		}
		if base == nil {
			base = g.transport
		}
		defer closeOwnedTransport(base, g.transport)()

		callCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		sess, st, err := connect(callCtx, base, endpoint, h, timeout, capBytes)
		if err != nil {
			outcome := classify(callCtx, st, err)
			return errorResult(upstreamMessage(outcome)), nil
		}
		defer func() { _ = sess.Close() }()
		var args any
		if req.Params != nil && len(req.Params.Arguments) > 0 {
			args = req.Params.Arguments
		}
		out, err := sess.CallTool(callCtx, &mcp.CallToolParams{Name: t.upstream, Arguments: args})
		if err != nil {
			outcome := classify(callCtx, st, err)
			return errorResult(upstreamMessage(outcome)), nil
		}
		return out, nil
	}
}
