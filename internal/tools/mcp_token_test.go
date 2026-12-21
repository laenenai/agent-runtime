package tools_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/laenenai/agent-runtime/internal/modelkeys"
	"github.com/laenenai/agent-runtime/internal/skills"
	"github.com/laenenai/agent-runtime/internal/toolauth"
	"github.com/laenenai/agent-runtime/internal/toolctx"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// newTestSigner makes the key a tool-token test verifies against.
func newTestSigner(t *testing.T) *toolauth.Signer {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	kid, err := toolauth.KeyID(pub)
	if err != nil {
		t.Fatalf("KeyID: %v", err)
	}
	return toolauth.NewSigner(priv, kid)
}

// mcpTestEnv is the trusted context an MCP call needs, with the given tenant
// baseline. Its identity is complete, so a test can mint a token unless the
// test itself removes a grant.
func mcpTestEnv(t *testing.T, baseline ...string) (tools.Env, *toolauth.Signer) {
	t.Helper()
	env := testEnv()
	env.Context = toolctx.Context{
		Tenant: "t1",
		User:   "u1",
		Thread: "th1",
		Run:    "r1",
		Label:  "internal",
		Claims: &toolctx.TokenClaims{Space: "s1", Roles: []string{"member"}},
	}
	signer := newTestSigner(t)
	env.MCP = &tools.MCPAuth{Signer: signer, BaselineTools: baseline, IdempotencyKeys: testMCPKeys{secret: "test-mcp-secret"}}
	return env, signer
}

// testMCPKeys computes MCP idempotency keys under a fixed test secret, as
// modelkeys.Resolver does under the runtime's shared secret.
type testMCPKeys struct{ secret string }

func (k testMCPKeys) MCPIdempotencyKey(_ context.Context, run, step string) (string, error) {
	return modelkeys.MCPIdempotencyKeyWith([]byte(k.secret), run, step), nil
}

// discoverForTarget discovers a single-target test server, whose tool names are
// not prefixed by a gateway target.
func discoverForTarget(t *testing.T, url, target string) map[string]tools.Tool {
	t.Helper()
	list, err := tools.Discover(context.Background(), tools.DiscoverConfig{URL: url, Target: target})
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	byName := make(map[string]tools.Tool, len(list))
	for _, tool := range list {
		byName[tool.Spec().Name] = tool
	}
	return byName
}

func TestMintRefusedOutsideSkill(t *testing.T) {
	t.Parallel()

	rec := &headerRecorder{}
	ts := newMCPTestServer(t, rec.record)
	discovered := discoverForTarget(t, ts.URL, "notes")
	rec.reset()

	catalog, err := skills.LoadCatalog(fstest.MapFS{
		"analyst/SKILL.md": {Data: []byte("---\nname: analyst\ndescription: Reads notes.\nallowed-tools: notes.get\n---\n")},
	})
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}

	env, _ := mcpTestEnv(t)
	env.Skills = catalog
	env.MCP.ActiveSkills = []string{"analyst"}

	res, err := discovered["mcp_notes_list"].Invoke(context.Background(), env, json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("Invoke: %v", err)
	}
	if !res.IsError {
		t.Fatal("a tool outside the active skill was invoked")
	}
	if calls := rec.headers(); len(calls) != 0 {
		t.Fatalf("%d requests reached the server for a refused call", len(calls))
	}

	// The same skill's declared tool is allowed.
	res, err = discovered["mcp_notes_get"].Invoke(context.Background(), env, json.RawMessage(`{"id":"1"}`))
	if err != nil {
		t.Fatalf("Invoke declared tool: %v", err)
	}
	if res.IsError {
		t.Fatalf("a tool the active skill declares was refused: %s", res.Content)
	}

	// The tenant baseline widens the run to a tool no skill declares.
	baselineEnv, _ := mcpTestEnv(t, "notes.list")
	res, err = discovered["mcp_notes_list"].Invoke(context.Background(), baselineEnv, json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("Invoke baseline tool: %v", err)
	}
	if res.IsError {
		t.Fatalf("a baseline tool was refused: %s", res.Content)
	}
}

func TestMintRefusedWhenStopped(t *testing.T) {
	t.Parallel()

	rec := &headerRecorder{}
	ts := newMCPTestServer(t, rec.record)
	discovered := discoverForTarget(t, ts.URL, "notes")
	rec.reset()

	env, _ := mcpTestEnv(t, "notes.list", "notes.get")
	env.MCP.Stopped = func(runtimeName, _ string) bool { return runtimeName == "mcp_notes_list" }

	res, err := discovered["mcp_notes_list"].Invoke(context.Background(), env, json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("Invoke: %v", err)
	}
	if !res.IsError {
		t.Fatal("a stopped tool was invoked")
	}
	if calls := rec.headers(); len(calls) != 0 {
		t.Fatalf("%d requests reached the server for a stopped call", len(calls))
	}

	// A tool the switch does not name still runs.
	res, err = discovered["mcp_notes_get"].Invoke(context.Background(), env, json.RawMessage(`{"id":"1"}`))
	if err != nil {
		t.Fatalf("Invoke allowed tool: %v", err)
	}
	if res.IsError {
		t.Fatalf("an unstoppped tool was refused: %s", res.Content)
	}
}

// TestMCPCallSpaceLess proves a space-less run can call an MCP tool: the tool
// token carries an empty space and verifies, while a malformed non-empty space
// is refused before any request is sent.
func TestMCPCallSpaceLess(t *testing.T) {
	t.Parallel()

	rec := &headerRecorder{}
	ts := newMCPTestServer(t, rec.record)
	discovered := discoverForTarget(t, ts.URL, "notes")
	env, signer := mcpTestEnv(t, "notes.list")
	env.Context.Claims = &toolctx.TokenClaims{}
	rec.reset()

	res, err := discovered["mcp_notes_list"].Invoke(context.Background(), env, json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("Invoke(mcp_notes_list) space-less: %v", err)
	}
	if res.IsError {
		t.Fatalf("a space-less run's MCP call was refused: %s", res.Content)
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
	raw := strings.TrimPrefix(calls[0].Get("Authorization"), "Bearer ")
	claims, err := verifier.Verify(context.Background(), raw)
	if err != nil {
		t.Fatalf("the space-less tool token did not verify: %v", err)
	}
	if claims.Space != "" {
		t.Fatalf("tool token space = %q, want empty", claims.Space)
	}

	badEnv, _ := mcpTestEnv(t, "notes.list")
	badEnv.Context.Claims = &toolctx.TokenClaims{Space: "bad space"}
	rec.reset()
	res, err = discovered["mcp_notes_list"].Invoke(context.Background(), badEnv, json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("Invoke with a malformed space: %v", err)
	}
	if !res.IsError {
		t.Fatal("a malformed space was accepted")
	}
	if got := rec.headers(); len(got) != 0 {
		t.Fatalf("%d requests reached the server for a malformed space", len(got))
	}
}

func TestMCPCallSendsBearerNotHeaders(t *testing.T) {
	t.Parallel()

	rec := &headerRecorder{}
	ts := newMCPTestServer(t, rec.record)
	discovered := discoverForTarget(t, ts.URL, "notes")
	env, signer := mcpTestEnv(t, "notes.list")
	rec.reset()

	if _, err := discovered["mcp_notes_list"].Invoke(context.Background(), env, json.RawMessage(`{}`)); err != nil {
		t.Fatalf("Invoke: %v", err)
	}

	calls := rec.headers()
	if len(calls) == 0 {
		t.Fatal("the MCP server saw no HTTP request")
	}

	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(signer.JWKS())
	}))
	t.Cleanup(jwks.Close)
	verifier := toolauth.NewToolVerifier(jwks.URL, "notes")

	verified := false
	for i, header := range calls {
		if value := header.Get("Authorization"); !strings.HasPrefix(value, "Bearer ") || len(value) == len("Bearer ") {
			t.Errorf("request %d has no bearer tool token", i)
		}
		for name := range header {
			if toolctx.IsContextHeader(name) {
				t.Errorf("request %d still sends trusted context header %s", i, name)
			}
		}
		raw := strings.TrimPrefix(header.Get("Authorization"), "Bearer ")
		claims, err := verifier.Verify(context.Background(), raw)
		if err != nil {
			t.Errorf("request %d token did not verify: %v", i, err)
			continue
		}
		if claims.Scope != "notes.list" || claims.Target != "notes" {
			t.Errorf("request %d token = aud %q scope %q, want notes / notes.list", i, claims.Target, claims.Scope)
		}
		if claims.Tenant != "t1" || claims.Subject != "u1" || claims.Run != "r1" || claims.Space != "s1" {
			t.Errorf("request %d token identity = %+v", i, claims)
		}
		verified = true
	}
	if !verified {
		t.Fatal("no request carried a verifiable tool token")
	}
}
