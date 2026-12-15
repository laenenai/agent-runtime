package main

import (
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
			if require {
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
