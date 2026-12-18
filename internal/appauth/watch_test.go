package appauth_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

const (
	typWatch    = "app-watch+jwt" //nolint:gosec // a JWT typ header value, not a credential
	watchTenant = "org_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
	watchRun    = "run_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
	watchJTI    = "wjt_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
)

// watchDoc returns a complete, valid watch-token payload.
func watchDoc(now time.Time) map[string]any {
	c := claimsFor(issuerID, deploymentID, now, 60*time.Second)
	c["tenant"] = watchTenant
	c["run"] = watchRun
	c["jti"] = watchJTI
	return c
}

func verifyWatch(t *testing.T, r *appauth.Registry, iss *testIssuer, now time.Time, doc map[string]any) (appauth.WatchToken, error) {
	t.Helper()
	return r.VerifyWatch(context.Background(), iss.mint(t, typWatch, iss.kid, doc), now, authn.NewMemoryReplayCache())
}

func TestWatchTokenLifetime(t *testing.T) {
	t.Parallel()
	iss := newTestIssuer(t)
	srv := newJWKS(t, iss.jwks(t))
	r := newRegistry(t, srv.URL())
	now := time.Now().UTC().Truncate(time.Second)

	t.Run("60_accepted", func(t *testing.T) {
		t.Parallel()
		doc := watchDoc(now)
		doc["exp"] = now.Add(60 * time.Second).Unix()
		got, err := verifyWatch(t, r, iss, now, doc)
		if err != nil {
			t.Fatalf("VerifyWatch: %v, want success", err)
		}
		if got.Iss != issuerID || got.Tenant != watchTenant || got.Run != watchRun || got.JTI != watchJTI {
			t.Fatalf("watch token = %+v, want the signed fields", got)
		}
		if got.IAT != now.Unix() || got.EXP != now.Add(60*time.Second).Unix() {
			t.Fatalf("watch times = %d/%d, want %d/%d", got.IAT, got.EXP, now.Unix(), now.Add(60*time.Second).Unix())
		}
	})
	t.Run("61_refused", func(t *testing.T) {
		t.Parallel()
		doc := watchDoc(now)
		doc["exp"] = now.Add(61 * time.Second).Unix()
		_, err := verifyWatch(t, r, iss, now, doc)
		requireRefused(t, err)
	})
}

func TestWatchRefusals(t *testing.T) {
	t.Parallel()
	iss := newTestIssuer(t)
	srv := newJWKS(t, iss.jwks(t))
	r := newRegistry(t, srv.URL())
	now := time.Now().UTC().Truncate(time.Second)

	cases := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{name: "expired", mutate: func(c map[string]any) {
			c["iat"] = now.Add(-121 * time.Second).Unix()
			c["exp"] = now.Add(-61 * time.Second).Unix()
		}},
		{name: "iat_in_future", mutate: func(c map[string]any) {
			c["iat"] = now.Add(61 * time.Second).Unix()
			c["exp"] = now.Add(121 * time.Second).Unix()
		}},
		{name: "wrong_deployment", mutate: func(c map[string]any) { c["aud"] = "agent-runtime:other" }},
		{name: "unknown_member", mutate: func(c map[string]any) { c["extra"] = "x" }},
		{name: "nbf_refused", mutate: func(c map[string]any) { c["nbf"] = now.Unix() }},
		{name: "missing_tenant", mutate: func(c map[string]any) { delete(c, "tenant") }},
		{name: "missing_run", mutate: func(c map[string]any) { delete(c, "run") }},
		{name: "missing_jti", mutate: func(c map[string]any) { delete(c, "jti") }},
		{name: "bad_tenant", mutate: func(c map[string]any) { c["tenant"] = "bad tenant" }},
		{name: "bad_run", mutate: func(c map[string]any) { c["run"] = "run/bad" }},
		{name: "bad_jti", mutate: func(c map[string]any) { c["jti"] = "" }},
		{name: "string_iat", mutate: func(c map[string]any) { c["iat"] = fmt.Sprint(now.Unix()) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			doc := watchDoc(now)
			tc.mutate(doc)
			_, err := verifyWatch(t, r, iss, now, doc)
			requireRefused(t, err)
		})
	}
}

func TestWatchFormerKinTypRefused(t *testing.T) {
	t.Parallel()
	iss := newTestIssuer(t)
	srv := newJWKS(t, iss.jwks(t))
	r := newRegistry(t, srv.URL())
	now := time.Now().UTC().Truncate(time.Second)
	ctx := context.Background()

	former := iss.mint(t, "kin-watch+jwt", iss.kid, watchDoc(now))
	_, formerErr := r.VerifyWatch(ctx, former, now, authn.NewMemoryReplayCache())
	requireRefused(t, formerErr)

	unknown := iss.mint(t, "never-a-known-typ+jwt", iss.kid, watchDoc(now))
	_, unknownErr := r.VerifyWatch(ctx, unknown, now, authn.NewMemoryReplayCache())
	requireRefused(t, unknownErr)

	if formerErr.Error() != unknownErr.Error() {
		t.Fatalf("kin-watch error = %q, want byte-identical to unknown typ %q", formerErr, unknownErr)
	}
}

func TestWatchTokenNotAcceptedAtOtherEndpoints(t *testing.T) {
	t.Parallel()
	iss := newTestIssuer(t)
	srv := newJWKS(t, iss.jwks(t))
	r := newRegistry(t, srv.URL())
	now := time.Now().UTC().Truncate(time.Second)
	ctx := context.Background()

	raw := iss.mint(t, typWatch, iss.kid, watchDoc(now))
	if _, err := r.VerifyWatch(ctx, raw, now, authn.NewMemoryReplayCache()); err != nil {
		t.Fatalf("VerifyWatch: %v, want success", err)
	}
	if _, err := r.VerifyMessage(ctx, raw, now, authn.NewMemoryReplayCache()); !errors.Is(err, appauth.ErrRefused) {
		t.Fatalf("VerifyMessage(watch token) = %v, want ErrRefused", err)
	}
	if _, err := r.VerifyApproval(ctx, raw, now, authn.NewMemoryReplayCache()); !errors.Is(err, appauth.ErrRefused) {
		t.Fatalf("VerifyApproval(watch token) = %v, want ErrRefused", err)
	}
	if _, err := r.VerifyControl(ctx, raw, now, authn.NewMemoryReplayCache()); !errors.Is(err, appauth.ErrRefused) {
		t.Fatalf("VerifyControl(watch token) = %v, want ErrRefused", err)
	}
}

// TestWatchReplayAcrossNodes proves two gateways sharing one replay store refuse
// a watch token already used at the other.
func TestWatchReplayAcrossNodes(t *testing.T) {
	_, js := testenv.NATS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	cache, err := authn.NewNATSReplayCache(ctx, js, 1)
	if err != nil {
		t.Fatalf("NewNATSReplayCache: %v", err)
	}
	iss := newTestIssuer(t)
	srv := newJWKS(t, iss.jwks(t))
	nodeA := newRegistry(t, srv.URL())
	nodeB := newRegistry(t, srv.URL())
	now := time.Now().UTC().Truncate(time.Second)

	raw := iss.mint(t, typWatch, iss.kid, watchDoc(now))
	if _, err := nodeA.VerifyWatch(ctx, raw, now, cache); err != nil {
		t.Fatalf("node A VerifyWatch: %v, want success", err)
	}
	if _, err := nodeB.VerifyWatch(ctx, raw, now, cache); !errors.Is(err, appauth.ErrRefused) {
		t.Fatalf("node B VerifyWatch = %v, want ErrRefused", err)
	}
}

type watchFailingReplay struct{}

func (watchFailingReplay) Seen(context.Context, string, time.Time) (bool, error) {
	return false, errors.New("replay store unavailable")
}

func TestWatchReplayStoreFailure(t *testing.T) {
	t.Parallel()
	iss := newTestIssuer(t)
	srv := newJWKS(t, iss.jwks(t))
	r := newRegistry(t, srv.URL())
	now := time.Now().UTC().Truncate(time.Second)
	raw := iss.mint(t, typWatch, iss.kid, watchDoc(now))

	if _, err := r.VerifyWatch(context.Background(), raw, now, nil); !errors.Is(err, appauth.ErrRefused) {
		t.Fatalf("nil replay = %v, want ErrRefused", err)
	}
	if _, err := r.VerifyWatch(context.Background(), raw, now, watchFailingReplay{}); !errors.Is(err, appauth.ErrRefused) {
		t.Fatalf("failing replay = %v, want ErrRefused", err)
	}
}
