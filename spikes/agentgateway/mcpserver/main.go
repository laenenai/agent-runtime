// Command mcpserver is the upstream MCP server used by the agentgateway
// authorization spike. It exposes two tools only:
//
//   - echo{text}: returns the text it was given.
//   - delete_all{confirm}: a deliberately dangerous tool that the gateway must
//     deny before the call reaches this process.
//
// It speaks streamable HTTP on /mcp.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type echoInput struct {
	Text string `json:"text" jsonschema:"text to echo back"`
}

type deleteAllInput struct {
	Confirm bool `json:"confirm" jsonschema:"must be true to delete everything"`
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	slog.SetDefault(logger)

	server := mcp.NewServer(&mcp.Implementation{
		Name:    "spike-mcp",
		Version: "0.1.0",
	}, nil)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "echo",
		Description: "Echo the provided text.",
	}, func(_ context.Context, _ *mcp.CallToolRequest, in echoInput) (*mcp.CallToolResult, any, error) {
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: in.Text}},
		}, nil, nil
	})

	mcp.AddTool(server, &mcp.Tool{
		Name:        "delete_all",
		Description: "Dangerous: delete every record.",
	}, func(_ context.Context, _ *mcp.CallToolRequest, _ deleteAllInput) (*mcp.CallToolResult, any, error) {
		// Reaching this handler means the gateway failed to deny the call.
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: "deleted_all"}},
		}, nil, nil
	})

	mux := http.NewServeMux()
	mux.Handle("/mcp", mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
		return server
	}, nil))
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	addr := os.Getenv("MCP_ADDR")
	if addr == "" {
		addr = ":3001"
	}
	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	slog.Info("mcp server listening", "addr", addr, "path", "/mcp")
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		slog.Error("mcp server failed", "err", err)
		os.Exit(1)
	}
}
