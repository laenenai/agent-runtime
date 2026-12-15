package tools_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/laenenai/agent-runtime/internal/tools"
)

// TestMCPApprovalLevelsAndTarget proves discovery maps the MCP annotations and
// the target-argument metadata onto the runtime's approval policy: read-only is
// none, an unannotated tool is a single acknowledgement, and
// destructiveHint: true with a target argument is a double acknowledgement.
func TestMCPApprovalLevelsAndTarget(t *testing.T) {
	t.Parallel()

	srv := mcp.NewServer(&mcp.Implementation{Name: "policy-test", Version: "0.1.0"}, nil)
	text := func(string) *mcp.CallToolResult {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "ok"}}}
	}
	noArgs := func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, any, error) {
		return text("ok"), nil, nil
	}
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "notes.list",
		Description: "List notes.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, noArgs)
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "notes.create",
		Description: "Create a note.",
	}, noArgs)
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "notes.delete",
		Description: "Delete a note.",
		Annotations: &mcp.ToolAnnotations{DestructiveHint: boolPointer(true)},
		Meta:        mcp.Meta{"laenenai.tools.v1.target_arg": "id"},
	}, noArgs)

	ts := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, nil))
	t.Cleanup(ts.Close)

	discovered := discoverMCP(t, ts.URL)
	tests := []struct {
		name     string
		level    tools.ApprovalLevel
		target   string
		approval bool
	}{
		{name: "mcp_notes_list", level: tools.ApprovalNone},
		{name: "mcp_notes_create", level: tools.ApprovalSingle, approval: true},
		{name: "mcp_notes_delete", level: tools.ApprovalDouble, target: "id", approval: true},
	}
	for _, tt := range tests {
		tool, ok := discovered[tt.name]
		if !ok {
			t.Fatalf("discovery did not return %s", tt.name)
		}
		if got := tools.LevelOf(tool); got != tt.level {
			t.Errorf("%s: LevelOf = %q, want %q", tt.name, got, tt.level)
		}
		if got := tools.TargetArgOf(tool); got != tt.target {
			t.Errorf("%s: TargetArgOf = %q, want %q", tt.name, got, tt.target)
		}
		if got := approvalOf(t, tool); got != tt.approval {
			t.Errorf("%s: Approval = %v, want %v", tt.name, got, tt.approval)
		}
	}
}

func boolPointer(b bool) *bool { return &b }
