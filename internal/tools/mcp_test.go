package tools_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/modelkeys"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// maxMCPTextBytes is the plan's limit on the text one MCP result may add to a
// prompt. It is written out rather than imported so a change to the constant
// has to be a deliberate change to what the model is promised.
const maxMCPTextBytes = 32 << 10

// newMCPTestServer serves the go-sdk tools the MCP tests exercise. onRequest,
// when set, sees every HTTP request before the SDK handles it; the idempotency
// test uses it to observe the header.
func newMCPTestServer(t *testing.T, onRequest func(*http.Request)) *httptest.Server {
	t.Helper()

	srv := mcp.NewServer(&mcp.Implementation{Name: "notes-test", Version: "0.1.0"}, nil)

	type noArgs struct{}
	type createArgs struct {
		Title string `json:"title" jsonschema:"note title"`
		Body  string `json:"body" jsonschema:"note body"`
	}
	text := func(s string) *mcp.CallToolResult {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: s}}}
	}

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "notes.list",
		Description: "List every note.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, func(context.Context, *mcp.CallToolRequest, noArgs) (*mcp.CallToolResult, any, error) {
		return text(`[{"id":"1","title":"first"}]`), nil, nil
	})

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "notes.get",
		Description: "Read one note.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, func(context.Context, *mcp.CallToolRequest, struct {
		ID string `json:"id" jsonschema:"note id"`
	},
	) (*mcp.CallToolResult, any, error) {
		return text(`{"id":"1","title":"first"}`), nil, nil
	})

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "notes.create",
		Description: "Create a note.",
	}, func(context.Context, *mcp.CallToolRequest, createArgs) (*mcp.CallToolResult, any, error) {
		return text(`{"id":"2"}`), nil, nil
	})

	// No annotations at all: the safe default is that it needs approval.
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "notes.unannotated",
		Description: "A tool that says nothing about what it changes.",
	}, func(context.Context, *mcp.CallToolRequest, noArgs) (*mcp.CallToolResult, any, error) {
		return text("ok"), nil, nil
	})

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "notes.long",
		Description: "Return more text than the model may receive.",
	}, func(context.Context, *mcp.CallToolRequest, noArgs) (*mcp.CallToolResult, any, error) {
		return text(strings.Repeat("a", 40<<10) + "TAIL"), nil, nil
	})

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "notes.fail",
		Description: "Always fails.",
	}, func(context.Context, *mcp.CallToolRequest, noArgs) (*mcp.CallToolResult, any, error) {
		return &mcp.CallToolResult{
			IsError: true,
			Content: []mcp.Content{&mcp.TextContent{Text: "note not found"}},
		}, nil, nil
	})

	var h http.Handler = mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
		return srv
	}, nil)
	if onRequest != nil {
		next := h
		h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			onRequest(r)
			next.ServeHTTP(w, r)
		})
	}
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)
	return ts
}

// discoverMCP fails the test when discovery does not work and returns the
// tools by their model-facing name.
func discoverMCP(t *testing.T, url string) map[string]tools.Tool {
	t.Helper()

	list, err := tools.DiscoverMCP(context.Background(), url)
	if err != nil {
		t.Fatalf("DiscoverMCP(%s): %v", url, err)
	}
	byName := make(map[string]tools.Tool, len(list))
	for _, tool := range list {
		byName[tool.Spec().Name] = tool
	}
	return byName
}

// approvalOf reads the approval flag from the Tool interface.
func approvalOf(t *testing.T, tool tools.Tool) bool {
	t.Helper()

	approver, ok := tool.(interface{ Approval() bool })
	if !ok {
		t.Fatalf("%s does not report whether it needs approval", tool.Spec().Name)
	}
	return approver.Approval()
}

func TestDiscoverMCP(t *testing.T) {
	t.Parallel()

	ts := newMCPTestServer(t, nil)
	got := discoverMCP(t, ts.URL)

	want := []string{
		"mcp_notes_create",
		"mcp_notes_fail",
		"mcp_notes_get",
		"mcp_notes_list",
		"mcp_notes_long",
		"mcp_notes_unannotated",
	}
	names := make([]string, 0, len(got))
	for name := range got {
		names = append(names, name)
	}
	slices.Sort(names)
	if !slices.Equal(names, want) {
		t.Fatalf("DiscoverMCP names = %v, want %v", names, want)
	}

	for name, tool := range got {
		if kind := tool.Kind(); kind != tools.KindMCP {
			t.Errorf("%s: kind = %q, want %q", name, kind, tools.KindMCP)
		}
		if !json.Valid(tool.Spec().Parameters) {
			t.Errorf("%s: parameters are not valid JSON: %s", name, tool.Spec().Parameters)
		}
	}

	if desc := got["mcp_notes_create"].Spec().Description; desc != "Create a note." {
		t.Errorf("mcp_notes_create description = %q, want the MCP description", desc)
	}

	// The parameters are the MCP input schema, required fields included.
	var schema struct {
		Type       string         `json:"type"`
		Properties map[string]any `json:"properties"`
		Required   []string       `json:"required"`
	}
	if err := json.Unmarshal(got["mcp_notes_create"].Spec().Parameters, &schema); err != nil {
		t.Fatalf("unmarshal create parameters: %v", err)
	}
	if schema.Type != "object" {
		t.Errorf("create parameters type = %q, want object", schema.Type)
	}
	for _, field := range []string{"title", "body"} {
		if _, ok := schema.Properties[field]; !ok {
			t.Errorf("create parameters have no %q property: %s", field, got["mcp_notes_create"].Spec().Parameters)
		}
		if !slices.Contains(schema.Required, field) {
			t.Errorf("create parameters do not require %q: %s", field, got["mcp_notes_create"].Spec().Parameters)
		}
	}

	// Approval: read-only tools run directly; a write and an unannotated tool
	// both ask first.
	for name, wantApproval := range map[string]bool{
		"mcp_notes_list":        false,
		"mcp_notes_get":         false,
		"mcp_notes_create":      true,
		"mcp_notes_unannotated": true,
	} {
		if gotApproval := approvalOf(t, got[name]); gotApproval != wantApproval {
			t.Errorf("%s: Approval() = %v, want %v", name, gotApproval, wantApproval)
		}
	}
}

func TestMCPInvokeWrapsAndCaps(t *testing.T) {
	t.Parallel()

	ts := newMCPTestServer(t, nil)
	tool := discoverForTarget(t, ts.URL, "notes")["mcp_notes_long"]
	env, _ := mcpTestEnv(t, "notes.long")

	res, err := tool.Invoke(context.Background(), env, json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("Invoke(mcp_notes_long): %v", err)
	}
	if res.IsError {
		t.Fatalf("Invoke(mcp_notes_long) returned an error result: %s", res.Content)
	}

	const open = `<untrusted_content source="mcp:notes.long">`
	const closeTag = "</untrusted_content>"
	if !strings.HasPrefix(res.Content, open) {
		t.Errorf("Content does not start with %q: %.120s", open, res.Content)
	}
	if !strings.HasSuffix(res.Content, closeTag) {
		t.Errorf("Content does not end with %q: ...%.120s", closeTag, res.Content)
	}
	inner := strings.TrimSuffix(strings.TrimPrefix(res.Content, open), closeTag)
	if len(inner) > maxMCPTextBytes {
		t.Errorf("wrapped text is %d bytes, want at most %d", len(inner), maxMCPTextBytes)
	}
	if !utf8.ValidString(inner) {
		t.Error("wrapped text is not valid UTF-8")
	}
	if strings.Contains(inner, "TAIL") {
		t.Error("wrapped text kept the part beyond the cap")
	}
	if !strings.Contains(inner, "[truncated]") {
		t.Error("wrapped text does not say it was truncated")
	}
}

func TestMCPInvokeErrorResult(t *testing.T) {
	t.Parallel()

	ts := newMCPTestServer(t, nil)
	tool := discoverForTarget(t, ts.URL, "notes")["mcp_notes_fail"]
	env, _ := mcpTestEnv(t, "notes.fail")

	res, err := tool.Invoke(context.Background(), env, json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("Invoke(mcp_notes_fail): %v", err)
	}
	if !res.IsError {
		t.Error("isError result was not reported as an error result")
	}
	if !strings.Contains(res.Content, "note not found") {
		t.Errorf("Content does not carry the MCP error text: %s", res.Content)
	}
	if !strings.HasPrefix(res.Content, `<untrusted_content source="mcp:notes.fail">`) {
		t.Errorf("error content is not wrapped as untrusted data: %s", res.Content)
	}
}

// TestMCPIdempotencyHeader (R3 Task 16g): every request of an MCP call
// carries the Idempotency-Key the run's keyer computes over its run and step
// ids: the same key for the same run and step (a retried or replayed step),
// another for another step, and never "<run>/<step>" or anything else
// derivable from the ids alone. Without a keyer the call is refused before
// any request.
func TestMCPIdempotencyHeader(t *testing.T) {
	t.Parallel()

	var (
		mu   sync.Mutex
		keys []string
		reqs int
	)
	ts := newMCPTestServer(t, func(r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		reqs++
		if key := r.Header.Get("Idempotency-Key"); key != "" {
			keys = append(keys, key)
		}
	})
	tool := discoverForTarget(t, ts.URL, "notes")["mcp_notes_list"]
	invoke := func(env tools.Env, step string) []string {
		t.Helper()
		mu.Lock()
		keys = nil
		mu.Unlock()
		env.RunID = "run-42"
		env.StepID = step
		env.Context.Run = "run-42"
		if _, err := tool.Invoke(context.Background(), env, json.RawMessage(`{}`)); err != nil {
			t.Fatalf("Invoke(mcp_notes_list): %v", err)
		}
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), keys...)
	}
	single := func(got []string) string {
		t.Helper()
		if len(got) == 0 {
			t.Fatal("no request carried an Idempotency-Key")
		}
		for _, k := range got {
			if k != got[0] {
				t.Fatalf("one call carried two Idempotency-Keys: %v", got)
			}
		}
		return got[0]
	}

	env, _ := mcpTestEnv(t, "notes.list")
	first := single(invoke(env, "step-7"))
	want := modelkeys.MCPIdempotencyKeyWith([]byte("test-mcp-secret"), "run-42", "step-7")
	if first != want {
		t.Fatalf("Idempotency-Key = %q, want the keyer's %q", first, want)
	}
	if first == "run-42/step-7" || strings.Contains(first, "run-42") || strings.Contains(first, "step-7") {
		t.Fatalf("Idempotency-Key %q is derivable from the run and step ids", first)
	}
	if replay := single(invoke(env, "step-7")); replay != first {
		t.Fatalf("a replayed step carried %q, want the same key %q", replay, first)
	}
	if next := single(invoke(env, "step-8")); next == first {
		t.Fatal("another step carried the same key")
	}
	other, _ := mcpTestEnv(t, "notes.list")
	other.MCP.IdempotencyKeys = testMCPKeys{secret: "another-secret"}
	if k := single(invoke(other, "step-7")); k == first {
		t.Fatal("the key does not depend on the secret")
	}

	none, _ := mcpTestEnv(t, "notes.list")
	none.MCP.IdempotencyKeys = nil
	mu.Lock()
	reqs = 0
	mu.Unlock()
	none.RunID, none.StepID, none.Context.Run = "run-42", "step-9", "run-42"
	res, err := tool.Invoke(context.Background(), none, json.RawMessage(`{}`))
	if err == nil || restate.IsTerminalError(err) || res.IsError {
		t.Fatalf("Invoke without a keyer = %+v, %v; want a retryable error", res, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if reqs != 0 {
		t.Fatalf("Invoke without a keyer sent %d requests", reqs)
	}
}

// TestMCPIdempotencyKeyFailureIsRetryable: a key-store outage must fail the
// step for Restate to retry, not produce a successful journal entry containing
// a terminal tool failure. The tool server is never called.
func TestMCPIdempotencyKeyFailureIsRetryable(t *testing.T) {
	t.Parallel()

	var reqs int
	ts := newMCPTestServer(t, func(*http.Request) { reqs++ })
	tool := discoverForTarget(t, ts.URL, "notes")["mcp_notes_list"]
	env, _ := mcpTestEnv(t, "notes.list")
	keyErr := errors.New("key store unavailable")
	env.MCP.IdempotencyKeys = mcpKeyerFunc(func(context.Context, string, string) (string, error) {
		return "", keyErr
	})
	reqs = 0 // discovery already happened; only the failing invocation is in scope
	res, err := tool.Invoke(context.Background(), env, json.RawMessage(`{}`))
	if !errors.Is(err, keyErr) || restate.IsTerminalError(err) {
		t.Fatalf("Invoke with an unavailable key store = %v, want the wrapped retryable cause", err)
	}
	if res.IsError || res.Content != "" {
		t.Fatalf("Invoke returned a journaled tool result: %+v", res)
	}
	if reqs != 0 {
		t.Fatalf("Invoke sent %d requests without an idempotency key", reqs)
	}
}

type mcpKeyerFunc func(context.Context, string, string) (string, error)

func (f mcpKeyerFunc) MCPIdempotencyKey(ctx context.Context, run, step string) (string, error) {
	return f(ctx, run, step)
}
