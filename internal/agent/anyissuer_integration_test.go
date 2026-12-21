package agent_test

import (
	"context"

	"github.com/laenenai/agent-runtime/internal/appauth"
)

// anyIssuer is an issuer registry that knows every issuer and grants no
// capability, for tests that run app threads but are not about the registry.
// An app run without any registry now stops (fail closed), so such tests need
// one.
type anyIssuer struct{}

func (anyIssuer) Current(_ context.Context, iss string) (appauth.Issuer, error) {
	return appauth.Issuer{Iss: iss}, nil
}
