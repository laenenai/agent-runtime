package callbacks

import (
	"context"

	"github.com/laenenai/agent-runtime/sdk/go/core"
)

// Claims is the verified view of a runtime call token, made available to the
// app's implementation through ClaimsFromContext. Fields not carried by the
// token kind are empty.
type Claims struct {
	Issuer string
	App    string
	Sub    string
	Tenant string
	Space  string
	Thread string
	MJTI   string
	Scope  string
	JTI    string
	Agent  string
	Grant  string
	Job    string
	Intent string
	Act    core.Actor
	IAT    int64
	EXP    int64
}

type claimsKey struct{}

func withClaims(ctx context.Context, claims Claims) context.Context {
	return context.WithValue(ctx, claimsKey{}, claims)
}

// ClaimsFromContext returns the verified claims of the call token the
// capability handler verified before invoking the implementation.
func ClaimsFromContext(ctx context.Context) (Claims, bool) {
	claims, ok := ctx.Value(claimsKey{}).(Claims)
	return claims, ok
}
