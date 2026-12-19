package apigw

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"connectrpc.com/connect"

	v1connect "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1/agentruntimev1connect"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// caller is the authenticated identity of one request, taken from the run token
// the interceptor verified. No part of it comes from a request header: a caller
// cannot name its own tenant, user, thread, space or roles.
type caller struct {
	tenant    string
	tenantKey tenancy.Key
	user      string
	claims    authn.RunClaims
}

// callerKey is the request context key holding the caller.
type callerKey struct{}

// callerFrom returns the caller the interceptor put in ctx. It can only be
// absent if a handler is mounted without the interceptor, which New never does.
func callerFrom(ctx context.Context) (caller, error) {
	c, ok := ctx.Value(callerKey{}).(caller)
	if !ok {
		return caller{}, unauthenticated("the request carries no verified run token")
	}
	return c, nil
}

// authInterceptor verifies the run token every call must carry.
//
// There is no development shortcut left: DEV_AUTH only widens which JWKS URL is
// allowed (plaintext for the local issuer), never whether a token is checked.
// A gateway whose verifier is not configured refuses every call, because a
// gateway that silently accepted unauthenticated traffic when misconfigured
// would expose every tenant's runs.
type authInterceptor struct {
	verifier *authn.Verifier
	app      *appauth.Registry
}

// newAuthInterceptor returns the interceptor for one gateway.
func newAuthInterceptor(verifier *authn.Verifier, app *appauth.Registry) connect.Interceptor {
	return &authInterceptor{verifier: verifier, app: app}
}

// authenticate verifies the request's bearer token and stores the caller in
// ctx.
func (i *authInterceptor) authenticate(ctx context.Context, header http.Header) (context.Context, error) {
	raw, ok := bearerToken(header)
	if !ok {
		return nil, unauthenticated("a run token is required")
	}
	if i.verifier == nil {
		return nil, unauthenticated("authentication is not configured")
	}
	claims, err := i.verifier.Verify(ctx, raw)
	if err != nil {
		if errors.Is(err, authn.ErrInvalidToken) {
			// One message for every refusal: which check failed is not the
			// caller's to learn.
			return nil, unauthenticated("the run token was refused")
		}
		// The key set or the replay store is unreachable. That is the
		// gateway's problem, not the token's, so it is not an authentication
		// failure — but it is still a refusal.
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("run token verification is unavailable"))
	}
	return context.WithValue(ctx, callerKey{}, caller{
		tenant:    claims.Tenant,
		tenantKey: tenancy.KeyFor(claims.Issuer, claims.Tenant),
		user:      claims.Subject,
		claims:    claims,
	}), nil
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

// WrapUnary implements connect.Interceptor.
func (i *authInterceptor) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		// SendMessage has a second, App-authenticated form: the bearer is a
		// message token, and the handler verifies it after picking its issuer
		// out of the signed payload. The issuer must be one this gateway
		// already trusts; an unknown issuer falls through to the run-token
		// verifier and is refused there.
		if i.app != nil && req.Spec().Procedure == v1connect.ThreadServiceSendMessageProcedure {
			if raw, ok := bearerToken(req.Header()); ok && appIssuer(i.app, raw) != "" {
				return next(ctx, req)
			}
		}
		// Approve authenticates itself: an app_approval command plus the
		// issuer's pinned certificate (§2.2). Without app_approval the handler
		// answers unauthenticated for every app (RM-2), never the role path.
		// GetRunStatus authenticates the app by its pinned client certificate
		// alone (§17): there is no signed object and no run token.
		if req.Spec().Procedure == v1connect.RunServiceApproveProcedure ||
			req.Spec().Procedure == v1connect.ControlServiceApplyAppControlProcedure ||
			req.Spec().Procedure == v1connect.RunServiceGetRunStatusProcedure {
			return next(ctx, req)
		}
		ctx, err := i.authenticate(ctx, req.Header())
		if err != nil {
			return nil, err
		}
		return next(ctx, req)
	}
}

// WrapStreamingClient implements connect.Interceptor. The gateway is a server;
// it has no client streams to authenticate.
func (i *authInterceptor) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return next
}

// WrapStreamingHandler implements connect.Interceptor.
func (i *authInterceptor) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return func(ctx context.Context, conn connect.StreamingHandlerConn) error {
		// WatchRun authenticates itself: a watch token plus the issuer's pinned
		// certificate (§2.2). There is no run-token path for WatchRun, so the
		// handler owns every refusal.
		if conn.Spec().Procedure == v1connect.RunServiceWatchRunProcedure {
			return next(ctx, conn)
		}
		ctx, err := i.authenticate(ctx, conn.RequestHeader())
		if err != nil {
			return err
		}
		return next(ctx, conn)
	}
}
