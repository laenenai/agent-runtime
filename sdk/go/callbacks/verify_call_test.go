package callbacks_test

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/laenenai/agent-runtime/sdk/go/callbacks"
	appskillsv1 "github.com/laenenai/agent-runtime/sdk/go/gen/app/skills/v1"
	skillsconnect "github.com/laenenai/agent-runtime/sdk/go/gen/app/skills/v1/v1connect"
)

// badCallVectors returns contract call-token vectors that must be refused by
// every runtime-call+jwt verifier (README §2.5, §2.6, §2.7), each with the
// rule it breaks. Every vector is a structurally valid compact JWS signed by
// the pinned key unless the rule it breaks is the signature itself.
func badCallVectors(t *testing.T, key testKey, now time.Time) []struct {
	name  string
	token string
} {
	t.Helper()
	mutateClaims := func(mutate func(map[string]any)) map[string]any {
		claims := callClaims(now, testAudience, "skills.status", "runtime", nil)
		mutate(claims)
		return claims
	}
	sign := func(typ string, claims map[string]any) string {
		return signEdToken(t, key, typ, claims)
	}
	skillAct := map[string]any{"kind": "skill", "name": "org/invoice-reader", "hash": "sha256:76fa5a5aa2d747e6b47dab38c428eaabc9e4848b647d9e67930f02cb90c2b273"}
	return []struct {
		name  string
		token string
	}{
		{
			name:  "not a token",
			token: "garbage",
		},
		{
			name:  "wrong audience",
			token: sign("runtime-call+jwt", mutateClaims(func(c map[string]any) { c["aud"] = "other-audience" })),
		},
		{
			name:  "wrong scope",
			token: sign("runtime-call+jwt", mutateClaims(func(c map[string]any) { c["scope"] = "skills.search" })),
		},
		{
			name:  "act kind skill refused at skills scopes",
			token: sign("runtime-call+jwt", mutateClaims(func(c map[string]any) { c["act"] = skillAct })),
		},
		{
			name: "act runtime with the wrong name",
			token: sign("runtime-call+jwt", mutateClaims(func(c map[string]any) {
				c["act"] = map[string]any{"kind": "runtime", "name": "agent-runtim", "hash": ""}
			})),
		},
		{
			name:  "wrong typ: an app token cannot stand in",
			token: sign("app-message+jwt", mutateClaims(func(c map[string]any) { c["scope"] = "skills.status" })),
		},
		{
			name:  "missing app claim",
			token: sign("runtime-call+jwt", mutateClaims(func(c map[string]any) { delete(c, "app") })),
		},
		{
			name: "app is another issuer's key",
			token: sign("runtime-call+jwt", mutateClaims(func(c map[string]any) {
				c["app"] = appKeyFor("https://other.example")
			})),
		},
		{
			name:  "app is the issuer URL",
			token: sign("runtime-call+jwt", mutateClaims(func(c map[string]any) { c["app"] = testIssuer })),
		},
		{
			name:  "lifetime over sixty seconds",
			token: sign("runtime-call+jwt", mutateClaims(func(c map[string]any) { c["exp"] = c["iat"].(int64) + 61 })),
		},
		{
			name: "expired beyond the leeway",
			token: sign("runtime-call+jwt", mutateClaims(func(c map[string]any) {
				c["iat"] = now.Unix() - 200
				c["exp"] = now.Unix() - 140
			})),
		},
		{
			name:  "issuer is not the pinned deployment",
			token: sign("runtime-call+jwt", mutateClaims(func(c map[string]any) { c["iss"] = "agent-runtime:other" })),
		},
		{
			name: "signature does not verify",
			token: func() string {
				good := sign("runtime-call+jwt", mutateClaims(func(map[string]any) {}))
				parts := strings.Split(good, ".")
				return parts[0] + "." + parts[1] + "." + "AAAA"
			}(),
		},
		{
			name: "unknown kid",
			token: signEdToken(t, newTestKey(t, "unknown-kid"), "runtime-call+jwt",
				mutateClaims(func(map[string]any) {})),
		},
	}
}

func TestVerifyCallAcceptsAndRefuses(t *testing.T) {
	t.Parallel()

	key := newTestKey(t, "runtime-kid")
	ks := newKeySource(t, key)
	verifier := newTestVerifier(t, ks.url(), func() time.Time { return testNow })

	good := signEdToken(t, key, "runtime-call+jwt",
		callClaims(testNow, testAudience, "skills.status", "runtime", nil))
	claims, err := verifier.VerifyCall(context.Background(), good, testAudience, "skills.status", "runtime")
	if err != nil {
		t.Fatalf("VerifyCall on a good token: %v", err)
	}
	if claims.Issuer != testDeployment || claims.App != appKeyFor(testIssuer) ||
		claims.Sub != testSub || claims.Tenant != testTenant || claims.Space != testSpace ||
		claims.Thread != testThread || claims.MJTI != testMJTI || claims.Scope != "skills.status" ||
		claims.JTI != "call-jti-1" || claims.Act.Kind != "runtime" ||
		claims.Act.Name != "agent-runtime" || claims.Act.Hash != "" {
		t.Fatalf("claims = %+v; want the token's verified claims", claims)
	}
	if claims.IAT != testNow.Unix() || claims.EXP != testNow.Unix()+60 {
		t.Fatalf("iat/exp = %d/%d; want %d/%d", claims.IAT, claims.EXP, testNow.Unix(), testNow.Unix()+60)
	}

	var firstRefusal string
	for _, vector := range badCallVectors(t, key, testNow) {
		vector := vector
		_, err := verifier.VerifyCall(context.Background(), vector.token, testAudience, "skills.status", "runtime")
		if err == nil {
			t.Fatalf("%s: VerifyCall accepted a refused vector", vector.name)
		}
		if strings.Contains(err.Error(), vector.token) || strings.Contains(err.Error(), testAudience) ||
			strings.Contains(err.Error(), testDeployment) || strings.Contains(err.Error(), testSub) {
			t.Fatalf("%s: refusal %q carries claim values", vector.name, err)
		}
		if firstRefusal == "" {
			firstRefusal = err.Error()
		} else if err.Error() != firstRefusal {
			t.Fatalf("%s: refusal %q differs from the opaque refusal %q", vector.name, err, firstRefusal)
		}
	}
}

// TestHandlerAndVerifyCallRefuseSameVectors proves the capability handler and
// VerifyCall share one implementation: every vector the handler refuses,
// VerifyCall refuses, and the one token the handler accepts, VerifyCall
// returns claims for.
func TestHandlerAndVerifyCallRefuseSameVectors(t *testing.T) {
	t.Parallel()

	key := newTestKey(t, "runtime-kid")
	ks := newKeySource(t, key)
	verifier := newTestVerifier(t, ks.url(), func() time.Time { return testNow })

	f := &fake{}
	handler, err := callbacks.NewSkillsHandler(f, callbacks.HandlerConfig{Verifier: verifier, Audience: testAudience})
	if err != nil {
		t.Fatalf("NewSkillsHandler: %v", err)
	}
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	client := skillsconnect.NewSkillDeliveryClient(srv.Client(), srv.URL)

	callHandler := func(token string) error {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err := client.GetStatus(ctx, requestWithBearer(connect.NewRequest(&appskillsv1.GetStatusRequest{}), token))
		return err
	}

	for _, vector := range badCallVectors(t, key, testNow) {
		vector := vector
		t.Run(vector.name, func(t *testing.T) {
			t.Parallel()
			before := f.calls.Load()
			if err := callHandler(vector.token); connect.CodeOf(err) != connect.CodeUnauthenticated {
				t.Fatalf("handler error = %v; want unauthenticated", err)
			}
			if got := f.calls.Load(); got != before {
				t.Fatalf("implementation was called %d times on a refused vector", got-before)
			}
			if _, err := verifier.VerifyCall(context.Background(), vector.token, testAudience, "skills.status", "runtime"); err == nil {
				t.Fatalf("VerifyCall accepted a vector the handler refuses")
			}
		})
	}

	good := signEdToken(t, key, "runtime-call+jwt",
		callClaims(testNow, testAudience, "skills.status", "runtime", nil))
	if err := callHandler(good); err != nil {
		t.Fatalf("handler refused the good token: %v", err)
	}
	if got := f.calls.Load(); got != 1 {
		t.Fatalf("implementation calls = %d; want 1", got)
	}
	claims, err := verifier.VerifyCall(context.Background(), good, testAudience, "skills.status", "runtime")
	if err != nil {
		t.Fatalf("VerifyCall refused the token the handler accepts: %v", err)
	}
	if claims.Sub != testSub || claims.Scope != "skills.status" {
		t.Fatalf("claims = %+v; want the good token's claims", claims)
	}
}
