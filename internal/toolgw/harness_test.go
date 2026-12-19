package toolgw_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/redpanda-data/protoc-gen-go-mcp/pkg/runtime/gosdk"

	"github.com/laenenai/agent-runtime/gen/go/laenenai/tools/v1/toolsv1mcp"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/controls"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
	"github.com/laenenai/agent-runtime/internal/toolauth"
	"github.com/laenenai/agent-runtime/internal/toolgw"
	"github.com/laenenai/agent-runtime/internal/toolsd/fx"
	"github.com/laenenai/agent-runtime/internal/toolsd/units"
)

const (
	appAIss   = "http://kin.test"
	otherIss  = "http://other.test"
	appAName  = "kin"
	otherName = "other"
)

// env is one in-process deployment: NATS, the runtime's key, the issuer
// registry, the controls watcher and a toolgw in front of fake upstreams.
type env struct {
	t       *testing.T
	ctx     context.Context
	nc      *nats.Conn
	js      jetstream.JetStream
	key     ed25519.PrivateKey
	kid     string
	signer  *toolauth.Signer
	jwks    *httptest.Server
	gw      *toolgw.Gateway
	gwURL   string
	toolsd  *httptest.Server
	regFile string
}

type envOpts struct {
	allowLocal     bool
	staleAfter     time.Duration
	production     bool
	openBaoAddress string
	openBaoToken   string
	now            func() time.Time
}

func newEnv(t *testing.T, o envOpts) *env {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	nc, js := testenv.NATS(t)
	if _, err := js.CreateOrUpdateKeyValue(ctx, jetstream.KeyValueConfig{
		Bucket:  toolgw.KVProviders,
		History: 5,
		Storage: jetstream.FileStorage,
	}); err != nil {
		t.Fatalf("ensure tool_providers bucket: %v", err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	kid, _ := toolauth.KeyID(pub)
	e := &env{t: t, ctx: ctx, nc: nc, js: js, key: priv, kid: kid, signer: toolauth.NewSigner(priv, kid)}
	e.jwks = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(e.signer.JWKS())
	}))
	t.Cleanup(e.jwks.Close)

	e.toolsd = newToolsd(t, e.jwks.URL)
	e.applyRegistry()
	reg, err := appauth.LoadIssuersFromKV(ctx, js, false)
	if err != nil {
		t.Fatal(err)
	}
	watcher, err := controls.NewWatcher(ctx, js)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-watcher.Ready():
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	gw, err := toolgw.New(ctx, js, toolgw.Config{
		JWKSURL:        e.jwks.URL,
		Registry:       reg,
		Controls:       watcher,
		AllowLocal:     o.allowLocal,
		StaleAfter:     o.staleAfter,
		Production:     o.production,
		OpenBaoAddress: o.openBaoAddress,
		OpenBaoToken:   o.openBaoToken,
		Now:            o.now,
	})
	if err != nil {
		t.Fatal(err)
	}
	e.gw = gw
	srv := httptest.NewServer(gw.Handler())
	t.Cleanup(srv.Close)
	e.gwURL = srv.URL + "/mcp"
	eventually(t, "gateway ready", func() bool { return e.gw.Ready() })
	return e
}

// applyRegistry writes the issuer registry with two apps (no capabilities).
func (e *env) applyRegistry() {
	e.t.Helper()
	doc := fmt.Sprintf(`deployment_id: agent-runtime:test
issuers:
  - iss: %s
    name: %s
    jwks_url: https://kin.example/jwks.json
    dev: true
  - iss: %s
    name: %s
    jwks_url: https://other.example/jwks.json
    dev: true
`, appAIss, appAName, otherIss, otherName)
	if e.regFile == "" {
		e.regFile = filepath.Join(e.t.TempDir(), "issuers.yaml")
	}
	if err := os.WriteFile(e.regFile, []byte(doc), 0o600); err != nil {
		e.t.Fatal(err)
	}
	reg, err := appauth.LoadIssuers(e.regFile, false)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := appauth.ApplyIssuers(e.ctx, e.js, reg, true, io.Discard); err != nil {
		e.t.Fatal(err)
	}
}

// putProvider writes one provider record into the tool_providers bucket.
func (e *env) putProvider(p toolgw.Provider) {
	e.t.Helper()
	raw, err := json.Marshal(p)
	if err != nil {
		e.t.Fatal(err)
	}
	kv, err := e.js.KeyValue(e.ctx, toolgw.KVProviders)
	if err != nil {
		e.t.Fatal(err)
	}
	if _, err := kv.Put(e.ctx, p.Name, raw); err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() {
		_ = kv.Delete(context.Background(), p.Name)
	})
}

func (e *env) runClaims(tenant string) authn.RunClaims {
	return authn.RunClaims{Subject: "u1", Tenant: tenant, Space: "s1", Thread: "at_th1", Roles: []string{"member"}}
}

// mint is the runtime's current per-call token for a run of tenant.
func (e *env) mint(tenant, aud, scope string) string {
	e.t.Helper()
	tok, err := e.signer.Mint(e.runClaims(tenant), toolauth.Act{Run: "r1"}, aud, scope)
	if err != nil {
		e.t.Fatal(err)
	}
	return tok
}

// mintRaw signs arbitrary tool-token claims, optionally with a typ header.
// act includes the fields the pre-T1 verifier requires plus the §12f shape.
func (e *env) mintRaw(typ string, claims map[string]any) string {
	e.t.Helper()
	return signRaw(e.t, e.key, e.kid, typ, claims)
}

func (e *env) mintRawWith(key ed25519.PrivateKey, kid, typ string, claims map[string]any) string {
	e.t.Helper()
	return signRaw(e.t, key, kid, typ, claims)
}

func signRaw(t *testing.T, key ed25519.PrivateKey, kid, typ string, claims map[string]any) string {
	t.Helper()
	opts := (&jose.SignerOptions{}).WithHeader("kid", kid)
	if typ != "" {
		opts = opts.WithType(jose.ContentType(typ))
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: key}, opts)
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(claims)
	signed, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := signed.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// mintForeign signs claims under a key the runtime never published.
func (e *env) mintForeign(typ string, claims map[string]any) string {
	e.t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		e.t.Fatal(err)
	}
	kid, _ := toolauth.KeyID(pub)
	return e.mintRawWith(priv, kid, typ, claims)
}

// tamperClaim changes one payload claim without re-signing, leaving the
// original header and signature bytes in place.
func tamperClaim(t *testing.T, token, claim string, value any) string {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token has %d parts", len(parts))
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	claims[claim] = value
	payload, err = json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return parts[0] + "." + base64.RawURLEncoding.EncodeToString(payload) + "." + parts[2]
}

func (e *env) baseClaims(aud, scope, app string) map[string]any {
	now := time.Now().Unix()
	claims := map[string]any{
		"iss":    "agent-runtime",
		"sub":    "u1",
		"aud":    aud,
		"iat":    now,
		"exp":    now + 60,
		"tenant": "t1",
		"space":  "s1",
		"thread": "at_th1",
		"scope":  scope,
		"act": map[string]any{
			"sub": "agent-runtime",
			"run": "r1", "thread": "at_th1",
			"kind": "tool", "name": "app/" + scope,
		},
	}
	if app != "" {
		claims["app"] = app
	}
	return claims
}

func (e *env) mintTyped(typ, aud, scope, app string) string {
	e.t.Helper()
	return e.mintRaw(typ, e.baseClaims(aud, scope, app))
}

func (e *env) mintTypedTenant(typ, aud, scope, app, tenant string) string {
	e.t.Helper()
	claims := e.baseClaims(aud, scope, app)
	claims["tenant"] = tenant
	return e.mintRaw(typ, claims)
}

// newEnvSigner returns a minter under a key the runtime never published.
func newEnvSigner(t *testing.T) func(aud, scope string) string {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	kid, _ := toolauth.KeyID(pub)
	s := toolauth.NewSigner(priv, kid)
	return func(aud, scope string) string {
		tok, err := s.Mint(authn.RunClaims{Subject: "u1", Tenant: "t1", Thread: "at_th1"}, toolauth.Act{Run: "r1"}, aud, scope)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
}

// appKey returns the contract's app key for an issuer.
func appKey(iss string) string { return tenancy.IssuerKeyFor(iss).String() }

// session opens an MCP session to toolgw that carries token and headers.
func (e *env) session(token string, extra http.Header) (*mcp.ClientSession, error) {
	h := http.Header{}
	for k, v := range extra {
		h[k] = v
	}
	if token != "" {
		h.Set("Authorization", "Bearer "+token)
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "toolgw-test", Version: "0"}, nil)
	ctx, cancel := context.WithTimeout(e.ctx, 10*time.Second)
	defer cancel()
	sess, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             e.gwURL,
		HTTPClient:           &http.Client{Transport: headerRT{h: h}},
		DisableStandaloneSSE: true,
		MaxRetries:           -1,
	}, nil)
	if err == nil {
		e.t.Cleanup(func() { _ = sess.Close() })
	}
	return sess, err
}

func (e *env) mustSession(token string) *mcp.ClientSession {
	e.t.Helper()
	sess, err := e.session(token, nil)
	if err != nil {
		e.t.Fatalf("connect: %v", err)
	}
	return sess
}

// list returns the exposed tool names a token sees.
func (e *env) list(token string) map[string]*mcp.Tool {
	e.t.Helper()
	res, err := e.mustSession(token).ListTools(e.ctx, nil)
	if err != nil {
		e.t.Fatalf("ListTools: %v", err)
	}
	out := make(map[string]*mcp.Tool, len(res.Tools))
	for _, tool := range res.Tools {
		out[tool.Name] = tool
	}
	return out
}

// call calls one tool with a token minted for it.
func (e *env) call(token, name string, args any, extra http.Header) (*mcp.CallToolResult, error) {
	e.t.Helper()
	sess, err := e.session(token, extra)
	if err != nil {
		return nil, err
	}
	return sess.CallTool(e.ctx, &mcp.CallToolParams{Name: name, Arguments: args})
}

type headerRT struct{ h http.Header }

func (rt headerRT) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	for k, v := range rt.h {
		r.Header[k] = v
	}
	return http.DefaultTransport.RoundTrip(r)
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("not within 5s: %s", what)
}

// rawPost sends a bare JSON-RPC request to toolgw, without the MCP client
// handshake, and returns the HTTP status and body.
func (e *env) rawPost(token, body string) (int, string) {
	e.t.Helper()
	req, err := http.NewRequestWithContext(e.ctx, http.MethodPost, e.gwURL, strings.NewReader(body))
	if err != nil {
		e.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	res, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	raw, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(raw)
}

func textOf(res *mcp.CallToolResult) string {
	if res == nil {
		return ""
	}
	var b strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			b.WriteString(tc.Text)
		}
	}
	return b.String()
}

// fakeProvider is a third-party MCP server that records incoming requests and
// headers.
type fakeProvider struct {
	srv      *httptest.Server
	mu       sync.Mutex
	requests int
	auth     []string
	ctxHdr   []string
	headers  []http.Header
}

func newFakeProvider(t *testing.T, tools ...string) *fakeProvider {
	t.Helper()
	server := mcp.NewServer(&mcp.Implementation{Name: "fake", Version: "0"}, nil)
	for _, name := range tools {
		name := name
		server.AddTool(&mcp.Tool{
			Name:        name,
			Description: "provider tool " + name,
			InputSchema: map[string]any{"type": "object"},
			Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
		}, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "result of " + name}}}, nil
		})
	}
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, nil)
	p := &fakeProvider{}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		p.requests++
		p.headers = append(p.headers, r.Header.Clone())
		if v := r.Header.Get("Authorization"); v != "" {
			p.auth = append(p.auth, v)
		}
		if v := r.Header.Get(toolgw.HeaderAgentContext); v != "" {
			p.ctxHdr = append(p.ctxHdr, v)
		}
		p.mu.Unlock()
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(p.srv.Close)
	return p
}

func (p *fakeProvider) snapshot() (requests int, auth []string, headers []http.Header) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.requests, append([]string(nil), p.auth...), append([]http.Header(nil), p.headers...)
}

// verifyingCalls requires a valid tool token with aud on every tools/call
// request, as toolsd does (metadata never needs one).
func verifyingCalls(jwksURL, aud string, next http.Handler) http.Handler {
	v := toolauth.NewToolVerifier(jwksURL, aud)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		check := r.Method == http.MethodPost
		if check {
			body, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(strings.NewReader(string(body)))
			check = strings.Contains(string(body), `"tools/call"`)
		}
		if check {
			raw := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if _, err := v.Verify(r.Context(), raw); err != nil {
				http.Error(w, "unauthenticated", http.StatusUnauthorized)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// newToolsd serves toolsd's generated fx and units MCP tools against a fake
// Frankfurter, requiring the forwarded runtime token with aud "toolsd".
func newToolsd(t *testing.T, jwksURL string) *httptest.Server {
	t.Helper()
	frank := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/currencies":
			_, _ = w.Write([]byte(`{"EUR":"Euro","USD":"United States Dollar"}`))
		default:
			_, _ = w.Write([]byte(`{"amount":1,"base":"EUR","date":"2026-01-02","rates":{"USD":1.1}}`))
		}
	}))
	t.Cleanup(frank.Close)
	fxSvc, err := fx.New(fx.Config{BaseURL: frank.URL, Clock: clock{}})
	if err != nil {
		t.Fatal(err)
	}
	raw, srv := gosdk.NewServer("toolsd", "0.1.0")
	toolsv1mcp.RegisterFxServiceHandler(srv, fx.MCP(fxSvc))
	toolsv1mcp.RegisterUnitsServiceHandler(srv, units.MCP(units.New()))
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return raw }, nil)
	ts := httptest.NewServer(verifyingCalls(jwksURL, "toolsd", h))
	t.Cleanup(ts.Close)
	return ts
}

type clock struct{}

func (clock) Now() time.Time { return time.Now() }
