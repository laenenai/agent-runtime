package tools_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"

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

func TestMCPIdempotencyHeader(t *testing.T) {
	t.Parallel()

	var (
		mu   sync.Mutex
		keys []string
	)
	ts := newMCPTestServer(t, func(r *http.Request) {
		if key := r.Header.Get("Idempotency-Key"); key != "" {
			mu.Lock()
			keys = append(keys, key)
			mu.Unlock()
		}
	})
	tool := discoverForTarget(t, ts.URL, "notes")["mcp_notes_list"]

	env, _ := mcpTestEnv(t, "notes.list")
	env.RunID = "run-42"
	env.StepID = "step-7"
	env.Context.Run = "run-42"
	if _, err := tool.Invoke(context.Background(), env, json.RawMessage(`{}`)); err != nil {
		t.Fatalf("Invoke(mcp_notes_list): %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	const want = "run-42/step-7"
	if !slices.Contains(keys, want) {
		t.Fatalf("no request carried Idempotency-Key %q; saw %v", want, keys)
	}
	for _, key := range keys {
		if key != want {
			t.Errorf("Idempotency-Key = %q, want %q", key, want)
		}
	}
}
