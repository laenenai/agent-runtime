package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"

	"github.com/laenenai/agent-runtime/internal/toolctx"
)

// contextMiddleware parses the trusted context the runtime attaches to every
// internal tool call and puts it in the request context. When require is true,
// a request without a complete context is refused: production must never run a
// tool without knowing whose data it is touching. When false (the dev
// default), a missing context is allowed so toolsd can be exercised with plain
// curl; a malformed context is ignored the same way because it carries no
// trusted values.
//
// The request log is DEBUG and names only the tenant and the run: a tool call
// may carry user data in its arguments and result, and neither belongs in a
// log line.
func contextMiddleware(require bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			next.ServeHTTP(w, r)
			return
		}
		c, err := toolctx.FromHeader(r.Header)
		if err != nil {
			if require && needsContext(r) {
				http.Error(w, "unauthenticated", http.StatusUnauthorized)
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		slog.Debug("toolsd: tool call", "tenant", c.Tenant, "run", c.Run)
		next.ServeHTTP(w, r.WithContext(toolctx.WithContext(r.Context(), c)))
	})
}

// maxMCPBody bounds how much of an MCP request is read to find its method.
const maxMCPBody = 1 << 20

// needsContext reports whether a request touches tenant data and so must carry
// the trusted context. Every Connect call does. On the MCP endpoint only
// tools/call does: initialize, tools/list and notifications are metadata, and
// the runtime discovers tools outside any run. The body is restored for the
// handler; an unreadable or oversized body is treated as needing context
// (fail-closed).
func needsContext(r *http.Request) bool {
	if r.URL.Path != "/mcp" || r.Method != http.MethodPost {
		return r.URL.Path != "/mcp" // GET/DELETE on /mcp manage the stream itself
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxMCPBody+1))
	_ = r.Body.Close()
	r.Body = io.NopCloser(bytes.NewReader(body))
	if err != nil || len(body) > maxMCPBody {
		return true
	}
	var one struct {
		Method string `json:"method"`
	}
	if json.Unmarshal(body, &one) == nil {
		return one.Method == "tools/call"
	}
	var batch []struct {
		Method string `json:"method"`
	}
	if json.Unmarshal(body, &batch) != nil {
		return true
	}
	for _, m := range batch {
		if m.Method == "tools/call" {
			return true
		}
	}
	return false
}
