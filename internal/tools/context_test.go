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
	tool := discoverMCP(t, ts.URL)["mcp_notes_list"]
	rec.reset()

	env := testEnv()
	env.Context = trustContext()
	if _, err := tool.Invoke(context.Background(), env, json.RawMessage(`{}`)); err != nil {
		t.Fatalf("Invoke(mcp_notes_list): %v", err)
	}

	want := env.Context.Header()
	calls := rec.headers()
	if len(calls) == 0 {
		t.Fatal("the MCP server saw no HTTP request")
	}
	for i, got := range calls {
		for _, name := range []string{
			toolctx.HeaderTenant,
			toolctx.HeaderUser,
			toolctx.HeaderThread,
			toolctx.HeaderRun,
			toolctx.HeaderModel,
			toolctx.HeaderLabel,
			toolctx.HeaderContextWindow,
			toolctx.HeaderTokensUsed,
		} {
			if gotValue, wantValue := got.Get(name), want.Get(name); gotValue != wantValue {
				t.Errorf("request %d: %s = %q, want %q", i, name, gotValue, wantValue)
			}
		}
	}
}

func TestModelCannotOverrideContext(t *testing.T) {
	t.Parallel()

	rec := &headerRecorder{}
	ts := newMCPTestServer(t, rec.record)
	tool := discoverMCP(t, ts.URL)["mcp_notes_list"]
	rec.reset()

	env := testEnv()
	env.Context = trustContext()
	args := json.RawMessage(`{"X-AR-Tenant":"evil","tenant":"evil","_meta":{"tenant":"evil"}}`)
	if _, err := tool.Invoke(context.Background(), env, args); err != nil {
		t.Fatalf("Invoke(mcp_notes_list): %v", err)
	}

	calls := rec.headers()
	if len(calls) == 0 {
		t.Fatal("the MCP server saw no HTTP request")
	}
	for i, got := range calls {
		if tenant := got.Get(toolctx.HeaderTenant); tenant != env.Context.Tenant {
			t.Errorf("request %d: %s = %q, want the Env tenant %q", i, toolctx.HeaderTenant, tenant, env.Context.Tenant)
		}
		for name, values := range got {
			for _, value := range values {
				if strings.Contains(value, "evil") {
					t.Errorf("request %d: model-controlled value reached header %s: %q", i, name, value)
				}
			}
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
