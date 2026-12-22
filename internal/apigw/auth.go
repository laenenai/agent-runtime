package apigw

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"connectrpc.com/connect"

	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// caller is the authenticated identity of one request. E-6 removed the
// run-token verifier that ever produced one, so callerFrom always refuses —
// the handlers that still call it answer unauthenticated until their rework
// (R3) gives them a caller of their own. No part of a caller ever came from a
// request header: a caller cannot name its own tenant, user, thread, space or
// roles.
type caller struct {
	tenant    string
	tenantKey tenancy.Key
	user      string
	claims    authn.RunClaims
}

// callerKey is the request context key holding the caller.
type callerKey struct{}

// callerFrom returns the caller of one request. No handler mounts a producer
// anymore, so this is the run-token path's one fixed refusal.
func callerFrom(ctx context.Context) (caller, error) {
	c, ok := ctx.Value(callerKey{}).(caller)
	if !ok {
		return caller{}, unauthenticated("the request carries no verified run token")
	}
	return c, nil
}

// hasRole reports whether the verified token carries role. Role names are
// compared exactly: a role is a claim the runtime acts on, not a job title.
func hasRole(roles []string, role string) bool {
	for _, got := range roles {
		if got == role {
			return true
		}
	}
	return false
}

// bearerToken extracts the token from an Authorization header. Only the Bearer
// scheme is accepted, and the token is never echoed in an error.
func bearerToken(header http.Header) (string, bool) {
	value := header.Get("Authorization")
	scheme, token, found := strings.Cut(value, " ")
	if !found || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	token = strings.TrimSpace(token)
	return token, token != ""
}

// unauthenticated refuses a request the gateway cannot authenticate. It never
// says whether a token was missing, malformed or refused.
func unauthenticated(reason string) error {
	return connect.NewError(connect.CodeUnauthenticated, errors.New(reason))
}
