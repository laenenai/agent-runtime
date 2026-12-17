package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"

	"github.com/laenenai/agent-runtime/internal/toolauth"
	"github.com/laenenai/agent-runtime/internal/toolctx"
)

// tokenMiddleware verifies the per-call tool token the runtime mints for every
// internal tool call and puts the identity it proves in the request context.
// When require is true, a tool call that touches tenant data must carry a valid
// token: production must never run a tool without knowing whose data it is
// touching. When false (a bare curl in development), a call without a token is
// allowed, but a token that is present and invalid is still refused.
//
// Metadata (initialize, tools/list and notifications) never needs a token,
// because discovery happens outside any run. A token on those requests is
// ignored: it may be the runtime's discovery service token, which is scoped for
// agentgateway and is not a tool context.
//
// The request log is DEBUG and names only the run and, for a Kin thread, its
// kt_ key: a tool call may carry user data in its arguments and result, and
// neither belongs in a log line. The token is never logged.
func tokenMiddleware(require bool, verifier *toolauth.ToolVerifier, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			next.ServeHTTP(w, r)
			return
		}
		// Metadata (initialize, tools/list, notifications) touches no tenant
		// data. It may carry the runtime's discovery service token, which is
		// scoped for agentgateway and is deliberately not a context token, so
		// it is ignored here.
		if !needsToken(r) {
			next.ServeHTTP(w, r)
			return
		}

		raw, present := bearerToken(r.Header)
		if !present {
			if require {
				http.Error(w, "unauthenticated", http.StatusUnauthorized)
				return
			}
			next.ServeHTTP(w, r)
			return
		}

		claims, err := verifier.Verify(r.Context(), raw)
		if err != nil {
			http.Error(w, "unauthenticated", http.StatusUnauthorized)
			return
		}
		c, err := toolctx.FromToken(claims)
		if err != nil {
			http.Error(w, "unauthenticated", http.StatusUnauthorized)
			return
		}
		attrs := []any{"run", c.Run}
		if strings.HasPrefix(c.Thread, "kt_") {
			attrs = append(attrs, "kt", c.Thread)
		}
		slog.Debug("toolsd: tool call", attrs...)
		next.ServeHTTP(w, r.WithContext(toolctx.WithContext(r.Context(), c)))
	})
}

// bearerToken extracts a bearer credential. The scheme comparison is
// case-insensitive, as RFC 9110 requires; an empty credential is not a token.
func bearerToken(h http.Header) (string, bool) {
	const prefix = "Bearer "
	raw := h.Get("Authorization")
	if len(raw) <= len(prefix) || !strings.EqualFold(raw[:len(prefix)], prefix) {
		return "", false
	}
	token := strings.TrimSpace(raw[len(prefix):])
	return token, token != ""
}

// maxMCPBody bounds how much of an MCP request is read to find its method.
const maxMCPBody = 1 << 20

// needsToken reports whether a request touches tenant data and so must carry a
// verified tool token. Every Connect call does. On the MCP endpoint only
// tools/call does: initialize, tools/list and notifications are metadata, and
// discovery happens outside any run. The body is restored for the handler; an
// unreadable or oversized body is treated as needing a token (fail-closed).
func needsToken(r *http.Request) bool {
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
