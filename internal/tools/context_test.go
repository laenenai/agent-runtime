package tools_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/toolauth"
	"github.com/laenenai/agent-runtime/internal/toolctx"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// trustContext is the context every test in this file attaches to Env.
func trustContext() toolctx.Context {
	return toolctx.Context{
		Tenant:        "t1",
		User:          "u1",
		Thread:        "th1",
		Run:           "r1",
		Model:         "glm-4.6",
		Label:         "internal",
		ContextWindow: 131072,
		TokensUsed:    42,
	}
}

// headerRecorder records the headers of every HTTP request a server sees.
type headerRecorder struct {
	mu   sync.Mutex
	seen []http.Header
}

func (r *headerRecorder) record(req *http.Request) {
	r.mu.Lock()
	r.seen = append(r.seen, req.Header.Clone())
	r.mu.Unlock()
}

func (r *headerRecorder) reset() {
	r.mu.Lock()
	r.seen = nil
	r.mu.Unlock()
}

func (r *headerRecorder) headers() []http.Header {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]http.Header(nil), r.seen...)
}

func TestMCPCallCarriesContext(t *testing.T) {
	t.Parallel()

	rec := &headerRecorder{}
	ts := newMCPTestServer(t, rec.record)
	tool := discoverForTarget(t, ts.URL, "notes")["mcp_notes_list"]
	env, signer := mcpTestEnv(t, "notes.list")
	rec.reset()

	if _, err := tool.Invoke(context.Background(), env, json.RawMessage(`{}`)); err != nil {
		t.Fatalf("Invoke(mcp_notes_list): %v", err)
	}

	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(signer.JWKS())
	}))
	t.Cleanup(jwks.Close)
	verifier := toolauth.NewToolVerifier(jwks.URL, "notes")

	calls := rec.headers()
	if len(calls) == 0 {
		t.Fatal("the MCP server saw no HTTP request")
	}
	for i, got := range calls {
		for name := range got {
			if toolctx.IsContextHeader(name) {
				t.Errorf("request %d still sends trusted context header %s", i, name)
			}
		}
		raw := strings.TrimPrefix(got.Get("Authorization"), "Bearer ")
		claims, err := verifier.Verify(context.Background(), raw)
		if err != nil {
			t.Errorf("request %d token did not verify: %v", i, err)
			continue
		}
		if claims.Tenant != env.Context.Tenant || claims.Subject != env.Context.User ||
			claims.Thread != env.Context.Thread || claims.Run != env.Context.Run ||
			claims.Label != env.Context.Label || claims.Space != env.Context.Claims.Space {
			t.Errorf("request %d token identity = %+v, want the Env context", i, claims)
		}
		if len(claims.Roles) != 1 || claims.Roles[0] != "member" {
			t.Errorf("request %d token roles = %v, want [member]", i, claims.Roles)
		}
	}
}

func TestModelCannotOverrideContext(t *testing.T) {
	t.Parallel()

	rec := &headerRecorder{}
	ts := newMCPTestServer(t, rec.record)
	tool := discoverForTarget(t, ts.URL, "notes")["mcp_notes_list"]
	env, signer := mcpTestEnv(t, "notes.list")
	rec.reset()

	args := json.RawMessage(`{"X-AR-Tenant":"evil","tenant":"evil","_meta":{"tenant":"evil"}}`)
	if _, err := tool.Invoke(context.Background(), env, args); err != nil {
		t.Fatalf("Invoke(mcp_notes_list): %v", err)
	}

	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(signer.JWKS())
	}))
	t.Cleanup(jwks.Close)
	verifier := toolauth.NewToolVerifier(jwks.URL, "notes")

	calls := rec.headers()
	if len(calls) == 0 {
		t.Fatal("the MCP server saw no HTTP request")
	}
	for i, got := range calls {
		for name, values := range got {
			for _, value := range values {
				if strings.Contains(value, "evil") {
					t.Errorf("request %d: model-controlled value reached header %s", i, name)
				}
			}
		}
		raw := strings.TrimPrefix(got.Get("Authorization"), "Bearer ")
		claims, err := verifier.Verify(context.Background(), raw)
		if err != nil {
			t.Errorf("request %d token did not verify: %v", i, err)
			continue
		}
		if claims.Tenant != env.Context.Tenant {
			t.Errorf("request %d token tenant = %q, want %q", i, claims.Tenant, env.Context.Tenant)
		}
	}
}

func TestFetchURLSendsNoContext(t *testing.T) {
	t.Parallel()

	rec := &headerRecorder{}
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.record(r)
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("external page"))
	}))
	t.Cleanup(page.Close)

	env := testEnv()
	env.Context = trustContext()
	r := tools.NewRegistry(tools.WebTools(tools.WebConfig{HTTP: page.Client()})...)
	if _, err := r.Invoke(context.Background(), env, llm.ToolCall{
		ID:        "call-1",
		Name:      "fetch_url",
		Arguments: json.RawMessage(`{"url":"` + page.URL + `"}`),
	}); err != nil {
		t.Fatalf("fetch_url: %v", err)
	}

	calls := rec.headers()
	if len(calls) != 1 {
		t.Fatalf("the page saw %d requests, want 1", len(calls))
	}
	for name := range calls[0] {
		if toolctx.IsContextHeader(name) {
			t.Errorf("fetch_url sent trusted context header %s to an external page", name)
		}
	}
}
