package apigw

import (
	"context"
	"errors"
	"net/http"

	"connectrpc.com/connect"
)

// caller is the authenticated identity of one request.
type caller struct {
	tenant string
	user   string
}

// callerKey is the request context key holding the caller.
type callerKey struct{}

// callerFrom returns the caller the interceptor put in ctx. It can only be
// absent if a handler is mounted without the interceptor, which New never does.
func callerFrom(ctx context.Context) (caller, error) {
	c, ok := ctx.Value(callerKey{}).(caller)
	if !ok {
		return caller{}, connect.NewError(connect.CodeUnauthenticated, errors.New("no caller in context"))
	}
	return c, nil
}

// authInterceptor authenticates every call before its handler runs.
//
// Development auth only: it trusts the X-Tenant and X-User headers, and only
// when Config.DevAuth is set. With it false every call is refused, which is the
// safe default until OIDC arrives — a gateway that silently accepted
// unauthenticated traffic when misconfigured would expose every tenant's runs.
type authInterceptor struct {
	devAuth bool
}

// newAuthInterceptor returns the interceptor for one gateway.
func newAuthInterceptor(devAuth bool) connect.Interceptor {
	return &authInterceptor{devAuth: devAuth}
}

// authenticate checks the request headers and stores the caller in ctx.
func (i *authInterceptor) authenticate(ctx context.Context, header http.Header) (context.Context, error) {
	if !i.devAuth {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("development auth is not enabled"))
	}
	tenant := header.Get("X-Tenant")
	user := header.Get("X-User")
	if tenant == "" || user == "" {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("X-Tenant and X-User are required"))
	}
	return context.WithValue(ctx, callerKey{}, caller{tenant: tenant, user: user}), nil
}

// WrapUnary implements connect.Interceptor.
func (i *authInterceptor) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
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
		ctx, err := i.authenticate(ctx, conn.RequestHeader())
		if err != nil {
			return err
		}
		return next(ctx, conn)
	}
}
