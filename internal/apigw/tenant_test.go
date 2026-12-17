package apigw

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/authn/authtest"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

func TestCallerCarriesTenantKey(t *testing.T) {
	t.Parallel()
	iss, err := authtest.New()
	if err != nil {
		t.Fatalf("authtest.New: %v", err)
	}
	jwks, err := iss.JWKS()
	if err != nil {
		t.Fatalf("issuer JWKS: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwks)
	}))
	t.Cleanup(srv.Close)

	raw, err := iss.Mint(authn.RunClaims{
		Subject: "u1",
		Tenant:  "t1",
		Space:   "sp1",
		Thread:  "s1",
		Label:   "internal",
	}, authtest.Options{})
	if err != nil {
		t.Fatalf("mint run token: %v", err)
	}

	verifier := authn.NewVerifier(srv.URL, authtest.DefaultIssuer, authn.Audience, authn.NewMemoryReplayCache())
	i := &authInterceptor{verifier: verifier}
	ctx, err := i.authenticate(context.Background(), http.Header{
		"Authorization": []string{"Bearer " + raw},
	})
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	c, err := callerFrom(ctx)
	if err != nil {
		t.Fatalf("callerFrom: %v", err)
	}
	if want := tenancy.KeyFor(authtest.DefaultIssuer, "t1"); c.tenantKey != want {
		t.Errorf("caller.tenantKey = %q, want %q", c.tenantKey, want)
	}
	if c.tenant != "t1" {
		t.Errorf("caller.tenant = %q, want the raw tenant t1", c.tenant)
	}
}
