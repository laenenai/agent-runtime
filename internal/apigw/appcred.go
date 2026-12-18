package apigw

import (
	"context"
	"errors"

	"connectrpc.com/connect"

	"github.com/laenenai/agent-runtime/internal/appauth"
)

// requireIssuerCert enforces the pinned client certificate of the issuer that
// signed a command. It reads the issuer entry authoritatively with
// Registry.Current and reuses appClientCertOK, so the pin check has one
// implementation for CreateThread, UpdateThreadSettings, Approve and control
// commands. The signature remains the authority; the certificate is defence in
// depth (§2.2).
func requireIssuerCert(ctx context.Context, iss string, reg *appauth.Registry) error {
	if reg == nil || iss == "" {
		return unauthenticated("App is not configured")
	}
	issuer, err := reg.Current(ctx, iss)
	if err != nil {
		if errors.Is(err, appauth.ErrUnavailable) {
			return connect.NewError(connect.CodeUnavailable, errors.New("the issuer registry is unavailable"))
		}
		return unauthenticated("App's client certificate was refused")
	}
	return appClientCertOK(ctx, issuer)
}
