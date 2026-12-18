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
		MCP: &tools.MCPAuth{Signer: e.signer, BaselineTools: []string{"fx_convert"}},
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
	cases := map[string]string{
		"none":         "",
		"garbage":      "not-a-token",
		"expired":      e.mintRaw("runtime-tool-list+jwt", withTimes(e.baseClaims("toolgw", "tools/list", ""), now-600, now-560)),
		"unknown aud":  e.mintTyped("runtime-tool-list+jwt", "someone-else", "tools/list", ""),
		"foreign key":  other("toolgw", "tools/list"),
		"long-lived":   e.mintRaw("runtime-tool-list+jwt", withTimes(e.baseClaims("toolgw", "tools/list", ""), now, now+3600)),
		"wrong issuer": e.mintRaw("runtime-tool-list+jwt", withField(e.baseClaims("toolgw", "tools/list", ""), "iss", "kin")),
		"wrong typ":    e.mintTyped("runtime-call+jwt", "toolgw", "tools/list", ""),
		"missing typ":  e.mintRaw("", e.baseClaims("toolgw", "tools/list", appKey(kinIss))),
	}
	for name, tok := range cases {
		if _, err := e.session(tok, nil); err == nil {
			t.Errorf("%s: connect succeeded", name)
		} else if strings.Contains(err.Error(), "expired") || strings.Contains(err.Error(), "audience") {
			t.Errorf("%s: refusal leaks detail: %v", name, err)
		}
	}
	// A valid token whose scope is another tool is refused at call time.
	if res, err := e.call(e.mint("t1", "toolsd", "other"), "toolsd_fx_convert", map[string]any{}, nil); err == nil && !res.IsError {
		t.Fatal("scope mismatch was accepted")
	}
	// A list token cannot call.
	if res, err := e.call(e.mint("t1", "toolsd", "tools/list"), "toolsd_fx_convert", map[string]any{}, nil); err == nil && !res.IsError {
		t.Fatal("list token called a tool")
	}
	// A call token cannot be presented on tools/list.
	if sess, err := e.session(e.mintTyped("runtime-tool+jwt", "toolgw", "tools/list", ""), nil); err == nil {
		if _, err := sess.ListTools(e.ctx, nil); err == nil {
			t.Fatal("call-typed token listed tools")
		}
	}
	// A list-typed token cannot be presented on tools/call.
	if res, err := e.call(e.mintTyped("runtime-tool-list+jwt", "toolsd", "fx_convert", ""), "toolsd_fx_convert", map[string]any{}, nil); err == nil && !res.IsError {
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
		Grants: []toolgw.Grant{{App: kinName, Tenants: []string{"*"}}},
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

	kinToken := e.mintTyped("runtime-tool+jwt", "probe", "echo", appKey(kinIss))
	otherToken := e.mintTyped("runtime-tool+jwt", "team", "ping", appKey(otherIss))
	var res *mcp.CallToolResult
	eventually(t, "kin calls probe", func() bool {
		var err error
		res, err = e.call(kinToken, "probe_echo", map[string]any{}, nil)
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

	// Discovery with a list token is also selected by the verified app.
	kinList := e.mintTyped("runtime-tool-list+jwt", "toolgw", "tools/list", appKey(kinIss))
	got := e.list(kinList)
	if got["probe_echo"] == nil || got["team_ping"] != nil {
		t.Fatalf("kin list = %v, want only probe_echo", keys(got))
	}
	otherList := e.mintTyped("runtime-tool-list+jwt", "toolgw", "tools/list", appKey(otherIss))
	got = e.list(otherList)
	if got["team_ping"] == nil || got["probe_echo"] != nil {
		t.Fatalf("other list = %v, want only team_ping", keys(got))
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
