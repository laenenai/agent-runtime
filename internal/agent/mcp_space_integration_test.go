package agent_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/testenv"
	"github.com/laenenai/agent-runtime/internal/toolauth"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// spaceLessMCPServer serves one read-only tool that returns a fixed text.
func spaceLessMCPServer(t *testing.T, called chan<- struct{}) *httptest.Server {
	t.Helper()
	srv := mcp.NewServer(&mcp.Implementation{Name: "space-less-test", Version: "0.1.0"}, nil)
	type noArgs struct{}
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "echo",
		Description: "Return a fixed result.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, func(context.Context, *mcp.CallToolRequest, noArgs) (*mcp.CallToolResult, any, error) {
		select {
		case called <- struct{}{}:
		default:
		}
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: "mcp result"}},
		}, nil, nil
	})
	ts := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
		return srv
	}, nil))
	t.Cleanup(ts.Close)
	return ts
}

// TestSpaceLessThreadRunCallsMCPTool proves a run with no space can call an MCP
// tool end to end, and a run with a malformed space is refused.
func TestSpaceLessThreadRunCallsMCPTool(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	_, js := testenv.NATS(t)
	called := make(chan struct{}, 1)
	mcpSrv := spaceLessMCPServer(t, called)
	discovered, err := tools.Discover(ctx, tools.DiscoverConfig{URL: mcpSrv.URL, Target: "tools"})
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	llmSrv := scriptedLiteLLM(t, func(n int32) []string {
		if n == 1 {
			return toolCall("mcp_echo", `{}`)
		}
		return text("done")
	})
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate tool signing key: %v", err)
	}
	kid, err := toolauth.KeyID(pub)
	if err != nil {
		t.Fatalf("tool key id: %v", err)
	}
	w := &agent.RunWorkflow{
		Issuers:       anyIssuer{},
		LLM:           llm.NewOpenAICompatible(llmSrv.URL, "test-key", nil),
		Model:         "test-model",
		Models:        []string{"test-model"},
		MaxSteps:      5,
		Registry:      tools.NewRegistry(discovered...),
		MCPKeys:       testMCPKeys{},
		Pub:           events.NewPublisher(js),
		Audit:         js,
		Signer:        toolauth.NewSigner(priv, kid),
		BaselineTools: []string{"echo"},
	}
	ing := testenv.RestateEndpoint(t,
		restate.Reflect(w),
		restate.Reflect(&agent.ThreadObject{}),
	)

	var send agent.SendOutput
	if err := ing.Call(ctx, "Thread", testThreadKey("t1", "s1"), "Send", withTenantKey(testThreadKey("t1", "s1"), agent.SendInput{
		Tenant:   "t1",
		User:     "u1",
		Space:    "",
		Messages: userMessages("call the MCP tool"),
	}), &send); err != nil {
		t.Fatalf("Send: %v", err)
	}
	var out agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, &ing, send.RunID, &out); err != nil {
		t.Fatalf("WorkflowOutput: %v", err)
	}
	if !messagesContain(out.Messages, "mcp result") {
		t.Fatalf("the model did not see the MCP result: %+v", out.Messages)
	}
	select {
	case <-called:
	default:
		t.Fatal("the MCP tool never started")
	}

	// A malformed non-empty space never starts a run.
	var badSend agent.SendOutput
	if err := ing.Call(ctx, "Thread", testThreadKey("t1", "s2"), "Send", withTenantKey(testThreadKey("t1", "s2"), agent.SendInput{
		Tenant:   "t1",
		User:     "u1",
		Space:    "bad space",
		Messages: userMessages("bad space"),
	}), &badSend); err != nil {
		t.Fatalf("Send malformed space: %v", err)
	}
	var badOut agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, &ing, badSend.RunID, &badOut); err == nil {
		t.Fatal("a run with a malformed space was accepted")
	}
}
