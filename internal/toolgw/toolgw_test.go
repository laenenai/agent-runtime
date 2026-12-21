package toolgw_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/laenenai/agent-runtime/internal/modelkeys"
	"github.com/laenenai/agent-runtime/internal/toolctx"
	"github.com/laenenai/agent-runtime/internal/toolgw"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// TestToolsdThroughToolgw drives toolsd's generated tools through toolgw with
// the runtime's own MCP client (tools.Discover and mcpTool.Invoke), unchanged:
// aud "toolsd" and scope "fx_convert", as with agentgateway today.
func TestToolsdThroughToolgw(t *testing.T) {
	t.Parallel()
	e := newEnv(t, envOpts{allowLocal: true})
	e.putProvider(toolgw.Provider{
		Name:     "toolsd",
		Endpoint: e.toolsd.URL + "/mcp",
		Dev:      true,
		Auth:     toolgw.Auth{Mode: toolgw.AuthRuntimeToken},
		DefaultPolicy: &toolgw.ToolPolicy{
			Risk:     toolgw.RiskRead,
			Approval: toolgw.ApprovalNone,
		},
		Tools: map[string]toolgw.ToolPolicy{
			"units_convert": {Risk: toolgw.RiskRead, Approval: toolgw.ApprovalSingle},
		},
		Grants: []toolgw.Grant{{App: toolgw.LocalApp, Tenants: []string{"*"}}},
	})

	listToken, err := e.signer.MintService("toolgw", "tools/list")
	if err != nil {
		t.Fatal(err)
	}
	var discovered []tools.Tool
	eventually(t, "toolsd tools discovered", func() bool {
		discovered, err = tools.Discover(e.ctx, tools.DiscoverConfig{URL: e.gwURL, Token: listToken, Targets: []string{"toolsd"}})
		return err == nil && len(discovered) == 3
	})
	byName := map[string]tools.Tool{}
	for _, tool := range discovered {
		byName[tool.Spec().Name] = tool
	}
	for _, name := range []string{"mcp_toolsd_fx_convert", "mcp_toolsd_fx_rates", "mcp_toolsd_units_convert"} {
		if byName[name] == nil {
			t.Fatalf("missing %s in %v", name, byName)
		}
	}
	// The operator's policy, not the server's hints, decides approval.
	if byName["mcp_toolsd_fx_convert"].Approval() {
		t.Error("fx_convert is read/none and must need no approval")
	}
	if !byName["mcp_toolsd_units_convert"].Approval() {
		t.Error("units_convert is classified approval single")
	}

	// The schemas survive the gateway unchanged.
	for name, tool := range e.list(listToken) {
		if tool.Description == "" || tool.InputSchema == nil || tool.OutputSchema == nil {
			t.Errorf("%s lost description or schemas through toolgw", name)
		}
	}

	env := tools.Env{
		Tenant: "t1", RunID: "r1", StepID: "s1",
		Context: toolctx.Context{
			Tenant: "t1", User: "u1", Thread: "th1", Run: "r1",
			Claims: &toolctx.TokenClaims{Space: "s1"},
		},
		MCP: &tools.MCPAuth{Signer: e.signer, BaselineTools: []string{"fx_convert"}, IdempotencyKeys: gwMCPKeys{}},
	}
	res, err := byName["mcp_toolsd_fx_convert"].Invoke(e.ctx, env, json.RawMessage(`{"amount":100,"from":"EUR","to":"USD"}`))
	if err != nil {
		t.Fatalf("Invoke: %v", err)
	}
	if res.IsError || !strings.Contains(res.Content, `"amount":110`) {
		t.Fatalf("fx_convert through toolgw = %+v", res)
	}
}

// TestTokensRefused: bad, expired, wrong-audience and wrong-typ tokens, and a
// scope that does not name the tool, are refused without detail.
func TestTokensRefused(t *testing.T) {
	t.Parallel()
	e := newEnv(t, envOpts{allowLocal: true})
	e.putProvider(toolgw.Provider{
		Name:     "toolsd",
		Endpoint: e.toolsd.URL + "/mcp",
		Dev:      true,
		Auth:     toolgw.Auth{Mode: toolgw.AuthRuntimeToken},
		DefaultPolicy: &toolgw.ToolPolicy{
			Risk:     toolgw.RiskRead,
			Approval: toolgw.ApprovalNone,
		},
		Grants: []toolgw.Grant{{App: toolgw.LocalApp, Tenants: []string{"*"}}},
	})
	eventually(t, "toolsd listed", func() bool {
		return e.list(e.mint("t1", "toolgw", "tools/list"))["toolsd_fx_convert"] != nil
	})

	now := time.Now().Unix()
	other := newEnvSigner(t)
	forgedApp := e.mintForeign("runtime-tool-list+jwt", e.baseClaims("toolgw", "tools/list", appKey(appAIss)))
	tamperedApp := tamperClaim(t,
		e.mintTyped("runtime-tool-list+jwt", "toolgw", "tools/list", appKey(otherIss)),
		"app", appKey(appAIss))
	cases := map[string]string{
		"none":               "",
		"garbage":            "not-a-token",
		"expired":            e.mintRaw("runtime-tool-list+jwt", withTimes(e.baseClaims("toolgw", "tools/list", ""), now-600, now-560)),
		"unknown aud":        e.mintTyped("runtime-tool-list+jwt", "someone-else", "tools/list", ""),
		"foreign key":        other("toolgw", "tools/list"),
		"long-lived":         e.mintRaw("runtime-tool-list+jwt", withTimes(e.baseClaims("toolgw", "tools/list", ""), now, now+3600)),
		"wrong issuer":       e.mintRaw("runtime-tool-list+jwt", withField(e.baseClaims("toolgw", "tools/list", ""), "iss", "kin")),
		"wrong typ":          e.mintTyped("runtime-call+jwt", "toolgw", "tools/list", ""),
		"missing typ":        e.mintRaw("", e.baseClaims("toolgw", "tools/list", appKey(appAIss))),
		"unknown app":        e.mintTyped("runtime-tool-list+jwt", "toolgw", "tools/list", appKey("http://ghost.test")),
		"forged app claim":   forgedApp,
		"tampered app claim": tamperedApp,
	}
	for name, tok := range cases {
		if _, err := e.session(tok, nil); err == nil {
			t.Errorf("%s: connect succeeded", name)
		} else if strings.Contains(err.Error(), "expired") || strings.Contains(err.Error(), "audience") {
			t.Errorf("%s: refusal leaks detail: %v", name, err)
		}
	}
	// Any MCP method other than tools/list, tools/call and the handshake is
	// refused with a bare 403.
	for _, method := range []string{"resources/list", "prompts/list", "tools/delete", "sampling/createMessage"} {
		status, body := e.rawPost(e.mint("t1", "toolgw", "tools/list"),
			`{"jsonrpc":"2.0","id":1,"method":"`+method+`"}`)
		if status != http.StatusForbidden || strings.TrimSpace(body) != http.StatusText(http.StatusForbidden) {
			t.Errorf("%s: status %d body %q, want bare 403", method, status, body)
		}
	}
	// A valid token whose scope is another tool is refused at call time.
	fxArgs := map[string]any{"amount": 1, "from": "EUR", "to": "USD"}
	if res, err := e.call(e.mint("t1", "toolsd", "other"), "toolsd_fx_convert", fxArgs, nil); err == nil && !res.IsError {
		t.Fatal("scope mismatch was accepted")
	}
	// A list token cannot call.
	if res, err := e.call(e.mint("t1", "toolsd", "tools/list"), "toolsd_fx_convert", fxArgs, nil); err == nil && !res.IsError {
		t.Fatal("list token called a tool")
	}
	// tools/list requires scope tools/list, not just the list typ.
	if sess, err := e.session(e.mintTyped("runtime-tool-list+jwt", "toolgw", "fx_convert", ""), nil); err == nil {
		if _, err := sess.ListTools(e.ctx, nil); err == nil {
			t.Fatal("list-typed token with a non-list scope listed tools")
		}
	}
	// A call token cannot be presented on tools/list.
	if sess, err := e.session(e.mintTyped("runtime-tool+jwt", "toolgw", "tools/list", ""), nil); err == nil {
		if _, err := sess.ListTools(e.ctx, nil); err == nil {
			t.Fatal("call-typed token listed tools")
		}
	}
	// A list-typed token cannot be presented on tools/call.
	if res, err := e.call(e.mintTyped("runtime-tool-list+jwt", "toolsd", "fx_convert", ""), "toolsd_fx_convert", fxArgs, nil); err == nil && !res.IsError {
		t.Fatal("list-typed token called a tool")
	}
}

func withTimes(claims map[string]any, iat, exp int64) map[string]any {
	claims["iat"] = iat
	claims["exp"] = exp
	return claims
}

func withField(claims map[string]any, key string, value any) map[string]any {
	claims[key] = value
	return claims
}

// TestViewFromVerifiedAppClaim proves the verified app claim, not aud, picks
// the app and its grants; aud only selects the provider.
func TestViewFromVerifiedAppClaim(t *testing.T) {
	t.Parallel()
	e := newEnv(t, envOpts{allowLocal: true})
	probe := newFakeProvider(t, "echo")
	team := newFakeProvider(t, "ping")
	e.putProvider(toolgw.Provider{
		Name:     "probe",
		Endpoint: probe.srv.URL,
		Dev:      true,
		Auth:     toolgw.Auth{Mode: toolgw.AuthNone},
		DefaultPolicy: &toolgw.ToolPolicy{
			Risk:     toolgw.RiskRead,
			Approval: toolgw.ApprovalNone,
		},
		Grants: []toolgw.Grant{{App: appAName, Tenants: []string{"*"}}},
	})
	e.putProvider(toolgw.Provider{
		Name:     "team",
		Endpoint: team.srv.URL,
		Dev:      true,
		Auth:     toolgw.Auth{Mode: toolgw.AuthNone},
		DefaultPolicy: &toolgw.ToolPolicy{
			Risk:     toolgw.RiskRead,
			Approval: toolgw.ApprovalNone,
		},
		Grants: []toolgw.Grant{{App: otherName, Tenants: []string{"*"}}},
	})

	appAToken := e.mintTyped("runtime-tool+jwt", "probe", "echo", appKey(appAIss))
	otherToken := e.mintTyped("runtime-tool+jwt", "team", "ping", appKey(otherIss))
	var res *mcp.CallToolResult
	eventually(t, "kin calls probe", func() bool {
		var err error
		res, err = e.call(appAToken, "probe_echo", map[string]any{}, nil)
		return err == nil && res != nil && !res.IsError
	})
	if textOf(res) != "result of echo" {
		t.Fatalf("kin probe call = %q", textOf(res))
	}
	eventually(t, "other calls team", func() bool {
		var err error
		res, err = e.call(otherToken, "team_ping", map[string]any{}, nil)
		return err == nil && res != nil && !res.IsError
	})

	// The aud selects "probe", but the verified app is other: refused.
	if res, err := e.call(e.mintTyped("runtime-tool+jwt", "probe", "echo", appKey(otherIss)), "probe_echo", map[string]any{}, nil); err == nil && !res.IsError {
		t.Fatal("other app reached kin's provider")
	}
	// No app claim (local) cannot use a provider granted only to kin.
	if res, err := e.call(e.mintTyped("runtime-tool+jwt", "probe", "echo", toolgw.LocalApp), "probe_echo", map[string]any{}, nil); err == nil && !res.IsError {
		t.Fatal("local view reached kin's provider")
	}
	// A malformed app claim is refused.
	if _, err := e.session(e.mintTyped("runtime-tool+jwt", "probe", "echo", "ap_bad"), nil); err == nil {
		t.Fatal("malformed app claim accepted")
	}

	// Grants are scoped per app and per tenant.
	scoped := newFakeProvider(t, "echo")
	e.putProvider(toolgw.Provider{
		Name:     "scoped",
		Endpoint: scoped.srv.URL,
		Dev:      true,
		Auth:     toolgw.Auth{Mode: toolgw.AuthNone},
		DefaultPolicy: &toolgw.ToolPolicy{
			Risk:     toolgw.RiskRead,
			Approval: toolgw.ApprovalNone,
		},
		Grants: []toolgw.Grant{{App: appAName, Tenants: []string{"t2"}}},
	})
	t1Call := e.mintTypedTenant("runtime-tool+jwt", "scoped", "echo", appKey(appAIss), "t1")
	if res, err := e.call(t1Call, "scoped_echo", map[string]any{}, nil); err == nil && !res.IsError {
		t.Fatal("t1 reached a provider granted only to t2")
	}
	t2Call := e.mintTypedTenant("runtime-tool+jwt", "scoped", "echo", appKey(appAIss), "t2")
	eventually(t, "t2 reaches scoped", func() bool {
		var err error
		res, err = e.call(t2Call, "scoped_echo", map[string]any{}, nil)
		return err == nil && res != nil && !res.IsError
	})
	if textOf(res) != "result of echo" {
		t.Fatalf("t2 scoped call = %q", textOf(res))
	}
	if got := e.list(e.mintTypedTenant("runtime-tool-list+jwt", "toolgw", "tools/list", appKey(appAIss), "t1")); got["scoped_echo"] != nil {
		t.Fatal("t1 listed a provider granted only to t2")
	}
	if got := e.list(e.mintTypedTenant("runtime-tool-list+jwt", "toolgw", "tools/list", appKey(appAIss), "t2")); got["scoped_echo"] == nil {
		t.Fatal("t2 did not list its granted provider")
	}

	// Another app's tool looks exactly like a tool that does not exist: the
	// same bare refusal in the same view.
	existingStatus, existingBody := e.rawPost(
		e.mintTyped("runtime-tool+jwt", "team", "ping", appKey(appAIss)),
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"team_ping"}}`)
	absentStatus, absentBody := e.rawPost(
		e.mintTyped("runtime-tool+jwt", "team", "ghost", appKey(appAIss)),
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"team_ghost"}}`)
	if existingStatus != http.StatusForbidden ||
		existingStatus != absentStatus || existingBody != absentBody {
		t.Fatalf("another app's tool (%d %q) differs from an absent tool (%d %q)",
			existingStatus, existingBody, absentStatus, absentBody)
	}

	// Discovery with a list token is also selected by the verified app.
	appAList := e.mintTyped("runtime-tool-list+jwt", "toolgw", "tools/list", appKey(appAIss))
	got := e.list(appAList)
	if got["probe_echo"] == nil || got["team_ping"] != nil {
		t.Fatalf("kin list = %v, want only probe_echo", keys(got))
	}
	otherList := e.mintTyped("runtime-tool-list+jwt", "toolgw", "tools/list", appKey(otherIss))
	got = e.list(otherList)
	if got["team_ping"] == nil || got["probe_echo"] != nil {
		t.Fatalf("other list = %v, want only team_ping", keys(got))
	}
}

// TestProviderAllowDeny proves the allow list filters a provider's tools and
// that the deny list wins over the allow list.
func TestProviderAllowDeny(t *testing.T) {
	t.Parallel()
	e := newEnv(t, envOpts{allowLocal: true})
	filtered := newFakeProvider(t, "keep", "denied", "dropped")
	e.putProvider(toolgw.Provider{
		Name:     "filter",
		Endpoint: filtered.srv.URL,
		Dev:      true,
		Auth:     toolgw.Auth{Mode: toolgw.AuthNone},
		Allow:    []string{"keep", "denied"},
		Deny:     []string{"denied"},
		DefaultPolicy: &toolgw.ToolPolicy{
			Risk:     toolgw.RiskRead,
			Approval: toolgw.ApprovalNone,
		},
		Grants: []toolgw.Grant{{App: toolgw.LocalApp, Tenants: []string{"*"}}},
	})
	eventually(t, "filtered provider listed", func() bool {
		return e.list(e.mint("t1", "toolgw", "tools/list"))["filter_keep"] != nil
	})
	got := e.list(e.mint("t1", "toolgw", "tools/list"))
	if got["filter_denied"] != nil {
		t.Fatal("deny-listed tool exposed despite allow")
	}
	if got["filter_dropped"] != nil {
		t.Fatal("tool outside the allow list exposed")
	}
	res, err := e.call(e.mint("t1", "filter", "keep"), "filter_keep", map[string]any{}, nil)
	if err != nil || res.IsError || textOf(res) != "result of keep" {
		t.Fatalf("allowed tool call = %+v, %v", res, err)
	}
	for _, tool := range []string{"denied", "dropped"} {
		if res, err := e.call(e.mint("t1", "filter", tool), "filter_"+tool, map[string]any{}, nil); err == nil && !res.IsError {
			t.Fatalf("%s tool callable", tool)
		}
	}
}

func keys(m map[string]*mcp.Tool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// TestUpstreamGuards: no redirects, a capped response, a timeout, no runtime
// token to an auth:none provider, and no loopback upstream without the dev flag.
func TestUpstreamGuards(t *testing.T) {
	t.Parallel()
	e := newEnv(t, envOpts{allowLocal: true})

	var hits atomic.Int32
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(elsewhere.Close)
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL+"/mcp", http.StatusTemporaryRedirect)
	}))
	t.Cleanup(redirector.Close)

	bigServer := mcp.NewServer(&mcp.Implementation{Name: "big", Version: "0"}, nil)
	bigServer.AddTool(&mcp.Tool{Name: "dump", InputSchema: map[string]any{"type": "object"}},
		func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: strings.Repeat("x", 1<<20)}}}, nil
		})
	bigServer.AddTool(&mcp.Tool{Name: "slow", InputSchema: map[string]any{"type": "object"}},
		func(ctx context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			select {
			case <-ctx.Done():
			case <-time.After(3 * time.Second):
			}
			return &mcp.CallToolResult{}, nil
		})
	bigServer.AddTool(&mcp.Tool{Name: "ok", InputSchema: map[string]any{"type": "object"}},
		func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "fine"}}}, nil
		})
	big := &fakeProvider{}
	bigH := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return bigServer }, nil)
	big.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		big.mu.Lock()
		if v := r.Header.Get("Authorization"); v != "" {
			big.auth = append(big.auth, v)
		}
		big.mu.Unlock()
		bigH.ServeHTTP(w, r)
	}))
	t.Cleanup(big.srv.Close)

	e.putProvider(toolgw.Provider{
		Name:     "redir",
		Endpoint: redirector.URL + "/mcp",
		Dev:      true,
		Auth:     toolgw.Auth{Mode: toolgw.AuthNone},
		DefaultPolicy: &toolgw.ToolPolicy{
			Risk:     toolgw.RiskRead,
			Approval: toolgw.ApprovalNone,
		},
		Grants: []toolgw.Grant{{App: toolgw.LocalApp, Tenants: []string{"*"}}},
	})
	e.putProvider(toolgw.Provider{
		Name:             "big",
		Endpoint:         big.srv.URL + "/mcp",
		Dev:              true,
		Auth:             toolgw.Auth{Mode: toolgw.AuthNone},
		Timeout:          toolgw.Duration(300 * time.Millisecond),
		MaxResponseBytes: 65536,
		DefaultPolicy: &toolgw.ToolPolicy{
			Risk:     toolgw.RiskRead,
			Approval: toolgw.ApprovalNone,
		},
		Grants: []toolgw.Grant{{App: toolgw.LocalApp, Tenants: []string{"*"}}},
	})
	// A non-dev provider must use https, not plain http. The provider record
	// fails validation on read, so it is dropped: the tool is absent and the
	// call fails closed without reaching the upstream.
	e.putProvider(toolgw.Provider{
		Name:     "plain",
		Endpoint: big.srv.URL + "/mcp",
		Dev:      false,
		Auth:     toolgw.Auth{Mode: toolgw.AuthNone},
		DefaultPolicy: &toolgw.ToolPolicy{
			Risk:     toolgw.RiskRead,
			Approval: toolgw.ApprovalNone,
		},
		Grants: []toolgw.Grant{{App: toolgw.LocalApp, Tenants: []string{"*"}}},
	})
	// Secret-mode providers are not configured with an inline credential yet;
	// they must fail closed and never see the runtime token.
	bearerProv := newFakeProvider(t, "ok")
	e.putProvider(toolgw.Provider{
		Name:     "bearer",
		Endpoint: bearerProv.srv.URL,
		Dev:      true,
		Auth:     toolgw.Auth{Mode: toolgw.AuthBearer, TokenRef: "toolgw/providers/bearer#token"},
		DefaultPolicy: &toolgw.ToolPolicy{
			Risk:     toolgw.RiskRead,
			Approval: toolgw.ApprovalNone,
		},
		Grants: []toolgw.Grant{{App: toolgw.LocalApp, Tenants: []string{"*"}}},
	})
	secretProv := newFakeProvider(t, "ok")
	e.putProvider(toolgw.Provider{
		Name:     "secret",
		Endpoint: secretProv.srv.URL,
		Dev:      true,
		Auth: toolgw.Auth{ //nolint:gosec // OpenBao references, not secret values
			Mode:            toolgw.AuthOAuthClientCredentials,
			TokenURL:        "https://auth.example/token",
			ClientID:        "client",
			ClientSecretRef: "toolgw/providers/secret#client_secret",
		},
		DefaultPolicy: &toolgw.ToolPolicy{
			Risk:     toolgw.RiskRead,
			Approval: toolgw.ApprovalNone,
		},
		Grants: []toolgw.Grant{{App: toolgw.LocalApp, Tenants: []string{"*"}}},
	})

	callAs := func(env *env, provider, tool string) *mcp.CallToolResult {
		t.Helper()
		var res *mcp.CallToolResult
		eventually(t, "provider loaded", func() bool {
			var err error
			res, err = env.call(env.mint("t1", provider, tool), provider+"_"+tool, map[string]any{}, nil)
			return err == nil
		})
		return res
	}

	if res := callAs(e, "redir", "anything"); !res.IsError || hits.Load() != 0 {
		t.Fatalf("redirect: result %+v, target hits %d", res, hits.Load())
	}
	if res := callAs(e, "big", "dump"); !res.IsError || !strings.Contains(textOf(res), "size limit") {
		t.Fatalf("oversized: %q", textOf(res))
	}
	if res := callAs(e, "big", "slow"); !res.IsError || !strings.Contains(textOf(res), "timed out") {
		t.Fatalf("slow: %q", textOf(res))
	}
	if res := callAs(e, "big", "ok"); res.IsError || textOf(res) != "fine" {
		t.Fatalf("after the cap, a normal call = %q", textOf(res))
	}
	big.mu.Lock()
	leaked := len(big.auth)
	big.mu.Unlock()
	if leaked != 0 {
		t.Fatalf("runtime token sent to an auth:none provider %d times", leaked)
	}

	// Plain http without dev is an invalid record dropped on read: the
	// provider is absent, so the call is refused before any upstream result.
	if res, err := e.call(e.mint("t1", "plain", "ok"), "plain_ok", map[string]any{}, nil); err == nil {
		t.Fatalf("dropped http provider call was not refused: %+v", res)
	} else if strings.Contains(err.Error(), "http") {
		t.Fatalf("http upstream refusal leaked endpoint detail: %v", err)
	}
	if got := e.list(e.mint("t1", "toolgw", "tools/list")); got["plain_ok"] != nil {
		t.Fatal("http upstream without dev was listed")
	}

	// A secret-mode provider gets neither the runtime token nor a request.
	for _, p := range []struct {
		name string
		prov *fakeProvider
	}{
		{name: "bearer", prov: bearerProv},
		{name: "secret", prov: secretProv},
	} {
		if res := callAs(e, p.name, "ok"); !res.IsError {
			t.Fatalf("%s provider was called: %+v", p.name, res)
		}
		requests, auth, headers := p.prov.snapshot()
		if requests != 0 || len(auth) != 0 || len(headers) != 0 {
			t.Fatalf("%s provider saw %d requests, auth %v", p.name, requests, auth)
		}
		if got := e.list(e.mint("t1", "toolgw", "tools/list")); got[p.name+"_ok"] != nil {
			t.Fatalf("%s provider was listed", p.name)
		}
	}

	// Without the dev flag, a loopback upstream is refused at dial time.
	strict := newEnv(t, envOpts{allowLocal: false})
	strict.putProvider(toolgw.Provider{
		Name:     "big",
		Endpoint: big.srv.URL + "/mcp",
		Dev:      true,
		Auth:     toolgw.Auth{Mode: toolgw.AuthNone},
		DefaultPolicy: &toolgw.ToolPolicy{
			Risk:     toolgw.RiskRead,
			Approval: toolgw.ApprovalNone,
		},
		Grants: []toolgw.Grant{{App: toolgw.LocalApp, Tenants: []string{"*"}}},
	})
	if res := callAs(strict, "big", "ok"); !res.IsError {
		t.Fatalf("loopback upstream reached without the dev flag: %q", textOf(res))
	}
}

// TestStaleWatchRefuses: once a watch is stale beyond the threshold toolgw is
// not ready and refuses requests instead of serving its old policy.
func TestStaleWatchRefuses(t *testing.T) {
	t.Parallel()
	e := newEnv(t, envOpts{allowLocal: true, staleAfter: 20 * time.Millisecond})
	e.putProvider(toolgw.Provider{
		Name:     "toolsd",
		Endpoint: e.toolsd.URL + "/mcp",
		Dev:      true,
		Auth:     toolgw.Auth{Mode: toolgw.AuthRuntimeToken},
		DefaultPolicy: &toolgw.ToolPolicy{
			Risk:     toolgw.RiskRead,
			Approval: toolgw.ApprovalNone,
		},
		Grants: []toolgw.Grant{{App: toolgw.LocalApp, Tenants: []string{"*"}}},
	})
	eventually(t, "toolsd listed while fresh", func() bool {
		return e.list(e.mint("t1", "toolgw", "tools/list"))["toolsd_fx_convert"] != nil
	})
	if !e.gw.Ready() {
		t.Fatal("gateway not ready while watches are fresh")
	}
	e.nc.Close()
	eventually(t, "gateway not ready after NATS disconnect", func() bool { return !e.gw.Ready() })
	listToken := e.mint("t1", "toolgw", "tools/list")
	if sess, err := e.session(listToken, nil); err == nil {
		if _, err := sess.ListTools(e.ctx, nil); err == nil {
			t.Fatal("stale gateway served tools/list")
		}
	}
	if res, err := e.call(e.mint("t1", "toolsd", "fx_convert"), "toolsd_fx_convert", map[string]any{"amount": 1, "from": "EUR", "to": "USD"}, nil); err == nil && !res.IsError {
		t.Fatal("stale gateway served tools/call")
	}
}

// TestOutboundHeadersAllowList: inbound request headers (X-AR-*, hop-by-hop,
// Proxy-Authorization and a blindly copied Authorization) never reach an
// upstream; only the gateway's allow-list does.
func TestOutboundHeadersAllowList(t *testing.T) {
	t.Parallel()
	e := newEnv(t, envOpts{allowLocal: true})
	up := newFakeProvider(t, "ok")
	e.putProvider(toolgw.Provider{
		Name:     "hdr",
		Endpoint: up.srv.URL,
		Dev:      true,
		Auth:     toolgw.Auth{Mode: toolgw.AuthRuntimeToken},
		DefaultPolicy: &toolgw.ToolPolicy{
			Risk:     toolgw.RiskRead,
			Approval: toolgw.ApprovalNone,
		},
		Grants: []toolgw.Grant{{App: toolgw.LocalApp, Tenants: []string{"*"}}},
	})
	tok := e.mintTyped("runtime-tool+jwt", "hdr", "ok", "")
	inbound := http.Header{
		toolctx.HeaderTenant:      []string{"t1"},
		toolctx.HeaderRun:         []string{"r1"},
		"X-AR-Extra":              []string{"smuggled"},
		"Proxy-Authorization":     []string{"Basic smuggled"},
		"Connection":              []string{"keep-alive"},
		"Keep-Alive":              []string{"timeout=5"},
		"X-Forwarded-For":         []string{"10.0.0.1"},
		"X-Custom-Inbound":        []string{"not-forwarded"},
		toolgw.HeaderAgentContext: []string{"ctx-ok"},
		"Idempotency-Key":         []string{"idem-1"},
	}
	var res *mcp.CallToolResult
	eventually(t, "header provider call", func() bool {
		var err error
		res, err = e.call(tok, "hdr_ok", map[string]any{}, inbound)
		return err == nil && res != nil && !res.IsError
	})
	if textOf(res) != "result of ok" {
		t.Fatalf("header provider call = %q", textOf(res))
	}
	requests, _, headers := up.snapshot()
	if requests == 0 {
		t.Fatal("upstream received no request")
	}
	for _, h := range headers {
		if got := h.Get("Authorization"); got != "Bearer "+tok {
			t.Errorf("Authorization = %q", got)
		}
		if got := h.Get("Agent-Context"); got != "ctx-ok" {
			t.Errorf("Agent-Context = %q", got)
		}
		if got := h.Get("Idempotency-Key"); got != "idem-1" {
			t.Errorf("Idempotency-Key = %q", got)
		}
		for _, name := range []string{
			toolctx.HeaderTenant, toolctx.HeaderRun, "X-AR-Extra",
			"Proxy-Authorization", "Connection", "Keep-Alive",
			"X-Forwarded-For", "X-Custom-Inbound",
		} {
			if v := h.Get(name); v != "" {
				t.Errorf("inbound header %s copied upstream: %q", name, v)
			}
		}
	}
}

// TestTypelessTokenRefusedAfterT1 is a TODO test for the transitional
// acceptance in authenticate: once T1 requires typ and app on every tool token,
// a token missing them must be refused.
func TestTypelessTokenRefusedAfterT1(t *testing.T) {
	t.Skip("closed in T1")
	t.Parallel()
	e := newEnv(t, envOpts{allowLocal: true})
	tok := e.mintRaw("", e.baseClaims("toolgw", "tools/list", ""))
	if sess, err := e.session(tok, nil); err == nil {
		if _, err := sess.ListTools(e.ctx, nil); err == nil {
			t.Fatal("token without typ/app was accepted")
		}
	}
}

// gwMCPKeys computes MCP idempotency keys under a fixed test secret (R3 Task
// 16g): the call's key is an HMAC, which toolgw forwards unchanged.
type gwMCPKeys struct{}

func (gwMCPKeys) MCPIdempotencyKey(_ context.Context, run, step string) (string, error) {
	return modelkeys.MCPIdempotencyKeyWith([]byte("toolgw-test-secret"), run, step), nil
}
