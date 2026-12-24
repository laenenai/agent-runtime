package authn_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/authn/authtest"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// jwksServer publishes a key set a test can replace, so a key rotation is
// visible without restarting the server.
type jwksServer struct {
	t    *testing.T
	keys atomic.Value // []byte
	srv  *httptest.Server
}

func newJWKS(t *testing.T, data []byte) *jwksServer {
	t.Helper()
	s := &jwksServer{t: t}
	s.keys.Store(data)
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(s.keys.Load().([]byte))
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *jwksServer) URL() string { return s.srv.URL }

func (s *jwksServer) set(data []byte) { s.keys.Store(data) }

// newVerifier builds a verifier against the server with a fresh replay cache.
func newVerifier(t *testing.T, s *jwksServer, issuer string) *authn.Verifier {
	t.Helper()
	return authn.NewVerifier(s.URL(), issuer, authn.Audience, authn.NewMemoryReplayCache())
}

// claims is a complete, valid run token's claims.
func claims() authn.RunClaims {
	return authn.RunClaims{
		Issuer:  authtest.DefaultIssuer,
		Subject: "u1",
		Tenant:  "t1",
		Space:   "s1",
		Thread:  "th1",
		Label:   "internal",
		Roles:   []string{"member", "approver"},
		Skills: []authn.SkillRef{
			{Name: "contract-review", Hash: "sha256:abc", URL: "https://skills.example/bundle?sig=secret"},
		},
	}
}

func TestVerifyHappyPath(t *testing.T) {
	t.Parallel()
	iss, err := authtest.New()
	if err != nil {
		t.Fatalf("authtest.New: %v", err)
	}
	jwks, err := iss.JWKS()
	if err != nil {
		t.Fatalf("JWKS: %v", err)
	}
	srv := newJWKS(t, jwks)
	v := newVerifier(t, srv, authtest.DefaultIssuer)

	want := claims()
	raw, err := iss.Mint(want, authtest.Options{})
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}

	got, err := v.Verify(context.Background(), raw)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if got.Issuer != want.Issuer || got.Subject != want.Subject {
		t.Errorf("issuer/subject = %q/%q, want %q/%q", got.Issuer, got.Subject, want.Issuer, want.Subject)
	}
	if got.Tenant != want.Tenant || got.Space != want.Space || got.Thread != want.Thread {
		t.Errorf("tenant/space/thread = %q/%q/%q, want %q/%q/%q",
			got.Tenant, got.Space, got.Thread, want.Tenant, want.Space, want.Thread)
	}
	if got.Label != want.Label {
		t.Errorf("label = %q, want %q", got.Label, want.Label)
	}
	if strings.Join(got.Roles, ",") != strings.Join(want.Roles, ",") {
		t.Errorf("roles = %v, want %v", got.Roles, want.Roles)
	}
	if len(got.Skills) != 1 || got.Skills[0] != want.Skills[0] {
		t.Errorf("skills = %v, want %v", got.Skills, want.Skills)
	}
	if got.JTI == "" {
		t.Error("jti is empty, want the token's identifier")
	}
	if got.ExpiresAt.IsZero() || got.IssuedAt.IsZero() {
		t.Errorf("times = %v/%v, want both set", got.ExpiresAt, got.IssuedAt)
	}
}

// b64 encodes one JWS part without padding.
func b64(data []byte) string { return base64.RawURLEncoding.EncodeToString(data) }

// rawToken assembles a compact JWS from its parts, for the malformed tokens the
// authtest issuer cannot produce.
func rawToken(header map[string]string, claimsJSON []byte, sig []byte) string {
	h, _ := json.Marshal(header)
	return b64(h) + "." + b64(claimsJSON) + "." + b64(sig)
}

func TestVerifyRejects(t *testing.T) {
	t.Parallel()
	iss, err := authtest.New()
	if err != nil {
		t.Fatalf("authtest.New: %v", err)
	}
	jwks, err := iss.JWKS()
	if err != nil {
		t.Fatalf("JWKS: %v", err)
	}
	srv := newJWKS(t, jwks)

	// A second key signs a token whose kid names the first: the signature does
	// not check out even though the kid is known.
	otherPub, otherKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate a second key: %v", err)
	}
	_ = otherPub

	now := time.Now()
	valid := claims()
	validJSON, err := json.Marshal(map[string]any{
		"iss": valid.Issuer, "sub": valid.Subject, "aud": authn.Audience,
		"exp": now.Add(10 * time.Minute).Unix(), "iat": now.Unix(), "jti": "jti-hs256",
		"tenant": valid.Tenant, "space": valid.Space, "thread": valid.Thread,
	})
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	mac := hmac.New(sha256.New, iss.PublicKey())
	mac.Write([]byte(b64([]byte(fmt.Sprintf(`{"alg":"HS256","typ":"JWT","kid":%q}`, iss.KeyID()))) +
		"." + b64(validJSON)))
	hs256 := rawToken(
		map[string]string{"alg": "HS256", "typ": "JWT", "kid": iss.KeyID()},
		validJSON,
		mac.Sum(nil),
	)
	none := rawToken(map[string]string{"alg": "none", "typ": "JWT", "kid": iss.KeyID()}, validJSON, nil)

	// mint mints one token with the claims a test wants and default options.
	mint := func(t *testing.T, c authn.RunClaims) string {
		t.Helper()
		raw, err := iss.Mint(c, authtest.Options{})
		if err != nil {
			t.Fatalf("Mint: %v", err)
		}
		return raw
	}

	tests := []struct {
		name string
		raw  string
	}{
		{name: "alg none", raw: none},
		{name: "HS256", raw: hs256},
		{
			name: "bad signature",
			raw: func() string {
				c := claims()
				raw, err := iss.Mint(c, authtest.Options{Key: otherKey, KeyID: iss.KeyID()})
				if err != nil {
					t.Fatalf("Mint: %v", err)
				}
				return raw
			}(),
		},
		{
			name: "wrong issuer",
			raw: mint(t, func() authn.RunClaims {
				c := claims()
				c.Issuer = "https://evil.example"
				return c
			}()),
		},
		{
			name: "wrong audience",
			raw: func() string {
				raw, err := iss.Mint(claims(), authtest.Options{Audience: "another-service"})
				if err != nil {
					t.Fatalf("Mint: %v", err)
				}
				return raw
			}(),
		},
		{
			name: "a tool token presented as a run token",
			raw: func() string {
				raw, err := iss.Mint(claims(), authtest.Options{Audience: "toolsd"})
				if err != nil {
					t.Fatalf("Mint: %v", err)
				}
				return raw
			}(),
		},
		{
			name: "expired",
			raw: mint(t, func() authn.RunClaims {
				c := claims()
				c.IssuedAt = now.Add(-10 * time.Minute)
				c.ExpiresAt = now.Add(-time.Minute)
				return c
			}()),
		},
		{
			name: "nbf in the future",
			raw: func() string {
				c := claims()
				raw, err := iss.Mint(c, authtest.Options{NotBefore: now.Add(5 * time.Minute)})
				if err != nil {
					t.Fatalf("Mint: %v", err)
				}
				return raw
			}(),
		},
		{
			name: "lifetime over 15 minutes",
			raw: mint(t, func() authn.RunClaims {
				c := claims()
				c.IssuedAt = now
				c.ExpiresAt = now.Add(20 * time.Minute)
				return c
			}()),
		},
		{
			name: "unknown kid after refresh",
			raw: func() string {
				raw, err := iss.Mint(claims(), authtest.Options{KeyID: "not-published", Key: otherKey})
				if err != nil {
					t.Fatalf("Mint: %v", err)
				}
				return raw
			}(),
		},
		{
			name: "missing jti",
			raw: func() string {
				raw, err := iss.Mint(claims(), authtest.Options{OmitJTI: true})
				if err != nil {
					t.Fatalf("Mint: %v", err)
				}
				return raw
			}(),
		},
		{
			name: "invalid tenant id",
			raw: mint(t, func() authn.RunClaims {
				c := claims()
				c.Tenant = "x*y"
				return c
			}()),
		},
		{
			name: "invalid subject id",
			raw: mint(t, func() authn.RunClaims {
				c := claims()
				c.Subject = "a/b"
				return c
			}()),
		},
		{
			name: "invalid space id",
			raw: mint(t, func() authn.RunClaims {
				c := claims()
				c.Space = "a.b"
				return c
			}()),
		},
		{
			name: "invalid thread id",
			raw: mint(t, func() authn.RunClaims {
				c := claims()
				c.Thread = "a/b"
				return c
			}()),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			v := newVerifier(t, srv, authtest.DefaultIssuer)
			_, err := v.Verify(context.Background(), tt.raw)
			if !errors.Is(err, authn.ErrInvalidToken) {
				t.Fatalf("Verify error = %v, want ErrInvalidToken", err)
			}
			if strings.Contains(err.Error(), tt.raw) {
				t.Error("the error echoes the token")
			}
		})
	}
}

// TestClaimsRenderWithoutTheSkillURL proves a skill's signed URL cannot reach a
// log line by accident: every fmt verb and slog's structured attribute render a
// placeholder instead. The JSON form is deliberately not redacted, because a
// SkillRef is the wire format between the gateway and the runtime.
func TestClaimsRenderWithoutTheSkillURL(t *testing.T) {
	t.Parallel()
	//nolint:gosec // a fake signature in a test URL, not a credential.
	secretURL := "https://skills.example/bundle?sig=top-secret"
	c := claims()
	c.Skills = []authn.SkillRef{{Name: "contract-review", Hash: "sha256:abc", URL: secretURL}}

	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	logger.Info("claims", "claims", c, "skill", c.Skills[0])

	renderings := []string{
		fmt.Sprintf("%v", c), fmt.Sprintf("%+v", c), fmt.Sprintf("%#v", c),
		fmt.Sprintf("%d", c), fmt.Sprintf("%x", c), fmt.Sprintf("%q", c),
		fmt.Sprintf("%v", c.Skills[0]), fmt.Sprintf("%d", c.Skills[0]),
		buf.String(),
	}
	for _, got := range renderings {
		if strings.Contains(got, "top-secret") || strings.Contains(got, "sig=") {
			t.Errorf("a rendering leaked the skill URL: %s", got)
		}
	}
	if !strings.Contains(buf.String(), "contract-review") {
		t.Errorf("the log line does not name the skill: %s", buf.String())
	}
}

// TestVerifyRejectsReplayedToken proves one jti is accepted once, so a captured
// token cannot be presented a second time within its lifetime.
func TestVerifyRejectsReplayedToken(t *testing.T) {
	t.Parallel()
	iss, err := authtest.New()
	if err != nil {
		t.Fatalf("authtest.New: %v", err)
	}
	jwks, err := iss.JWKS()
	if err != nil {
		t.Fatalf("JWKS: %v", err)
	}
	srv := newJWKS(t, jwks)
	v := newVerifier(t, srv, authtest.DefaultIssuer)

	raw, err := iss.Mint(claims(), authtest.Options{})
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	if _, err := v.Verify(context.Background(), raw); err != nil {
		t.Fatalf("first Verify: %v", err)
	}
	if _, err := v.Verify(context.Background(), raw); !errors.Is(err, authn.ErrInvalidToken) {
		t.Fatalf("second Verify error = %v, want ErrInvalidToken", err)
	}
}

// TestReplayKeysPerIssuer is the review-focus case for replay: two issuers
// that mint the same jti get independent replay keys, so one app can neither
// be refused because the other used the jti nor burn it for the other.
func TestReplayKeysPerIssuer(t *testing.T) {
	t.Parallel()

	const (
		issuerA = "https://a.example"
		issuerB = "https://b.example"
		jti     = "shared-jti"
	)
	issA, err := authtest.New()
	if err != nil {
		t.Fatalf("authtest.New (A): %v", err)
	}
	issB, err := authtest.New()
	if err != nil {
		t.Fatalf("authtest.New (B): %v", err)
	}
	jwksA, err := issA.JWKS()
	if err != nil {
		t.Fatalf("JWKS (A): %v", err)
	}
	jwksB, err := issB.JWKS()
	if err != nil {
		t.Fatalf("JWKS (B): %v", err)
	}

	cache := authn.NewMemoryReplayCache()
	vA := authn.NewVerifier(newJWKS(t, jwksA).URL(), issuerA, authn.Audience, cache)
	vB := authn.NewVerifier(newJWKS(t, jwksB).URL(), issuerB, authn.Audience, cache)

	mint := func(t *testing.T, iss *authtest.Issuer, issuer string) string {
		t.Helper()
		c := claims()
		c.Issuer = issuer
		c.JTI = jti
		raw, err := iss.Mint(c, authtest.Options{})
		if err != nil {
			t.Fatalf("Mint for %s: %v", issuer, err)
		}
		return raw
	}
	rawA := mint(t, issA, issuerA)
	rawB := mint(t, issB, issuerB)

	if _, err := vA.Verify(context.Background(), rawA); err != nil {
		t.Fatalf("A's first Verify: %v", err)
	}
	if _, err := vB.Verify(context.Background(), rawB); err != nil {
		t.Fatalf("B's first Verify with A's jti: %v", err)
	}
	if _, err := vA.Verify(context.Background(), rawA); !errors.Is(err, authn.ErrInvalidToken) {
		t.Fatalf("A's second Verify error = %v, want ErrInvalidToken", err)
	}
	if _, err := vB.Verify(context.Background(), rawB); !errors.Is(err, authn.ErrInvalidToken) {
		t.Fatalf("B's second Verify error = %v, want ErrInvalidToken", err)
	}
}

// TestReplayRejectedAcrossReplicas is the review-focus case: two API gateway
// replicas share the NATS KV bucket, so a token used at one is refused by the
// other.
func TestReplayRejectedAcrossReplicas(t *testing.T) {
	_, js := testenv.NATS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	cache, err := authn.NewNATSReplayCache(ctx, js, 1)
	if err != nil {
		t.Fatalf("NewNATSReplayCache: %v", err)
	}
	iss, err := authtest.New()
	if err != nil {
		t.Fatalf("authtest.New: %v", err)
	}
	jwks, err := iss.JWKS()
	if err != nil {
		t.Fatalf("JWKS: %v", err)
	}
	srv := newJWKS(t, jwks)

	replicaA := authn.NewVerifier(srv.URL(), authtest.DefaultIssuer, authn.Audience, cache)
	replicaB := authn.NewVerifier(srv.URL(), authtest.DefaultIssuer, authn.Audience, cache)

	raw, err := iss.Mint(claims(), authtest.Options{})
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	if _, err := replicaA.Verify(ctx, raw); err != nil {
		t.Fatalf("replica A Verify: %v", err)
	}
	if _, err := replicaB.Verify(ctx, raw); !errors.Is(err, authn.ErrInvalidToken) {
		t.Fatalf("replica B Verify error = %v, want ErrInvalidToken", err)
	}
}

// TestNATSReplayCacheExpiresAKey proves the bucket does not grow forever: the
// entry is written with the token's remaining lifetime as its TTL.
func TestNATSReplayCacheExpiresAKey(t *testing.T) {
	_, js := testenv.NATS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	cache, err := authn.NewNATSReplayCache(ctx, js, 1)
	if err != nil {
		t.Fatalf("NewNATSReplayCache: %v", err)
	}
	// A one-second lifetime is the shortest the KV accepts.
	seen, err := cache.Seen(ctx, "jti-ttl", time.Now().Add(time.Second))
	if err != nil || seen {
		t.Fatalf("first Seen = %v, %v; want false, nil", seen, err)
	}
	// The jti becomes a KV key, so anything that is not an identifier is
	// refused before it is written.
	if _, err := cache.Seen(ctx, "a.b", time.Now().Add(time.Minute)); !errors.Is(err, natsx.ErrInvalidID) {
		t.Fatalf("Seen with an invalid jti = %v, want ErrInvalidID", err)
	}
	seen, err = cache.Seen(ctx, "jti-ttl", time.Now().Add(time.Second))
	if err != nil || !seen {
		t.Fatalf("second Seen = %v, %v; want true, nil", seen, err)
	}

	deadline := time.Now().Add(10 * time.Second)
	for {
		seen, err = cache.Seen(ctx, "jti-ttl", time.Now().Add(time.Minute))
		if err != nil {
			t.Fatalf("Seen after expiry: %v", err)
		}
		if !seen {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the entry outlived its TTL")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// TestReplayCacheUnderApigwDevPermissions proves the shared replay bucket works
// for the API gateway's real dev identity: it may create token_jti, record a
// jti, and see it again. It pins that the nats.conf grants cover the token
// bucket, so a gateway start-up in the dev stack cannot fail on permissions.
func TestReplayCacheUnderApigwDevPermissions(t *testing.T) {
	dev := testenv.NATSDevConfig(t)
	nc := dev.Connect(t, "gateway-keys")
	js, err := jetstream.New(nc)
	if err != nil {
		t.Fatalf("jetstream: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	cache, err := authn.NewNATSReplayCache(ctx, js, 1)
	if err != nil {
		t.Fatalf("NewNATSReplayCache as the apigw user: %v", err)
	}
	seen, err := cache.Seen(ctx, "jti-permissions", time.Now().Add(time.Minute))
	if err != nil || seen {
		t.Fatalf("first Seen = %v, %v; want false, nil", seen, err)
	}
	seen, err = cache.Seen(ctx, "jti-permissions", time.Now().Add(time.Minute))
	if err != nil || !seen {
		t.Fatalf("second Seen = %v, %v; want true, nil", seen, err)
	}
}

// TestJWKSRefreshOnUnknownKid proves a key rotation is picked up: a token signed
// by the new key is accepted although the first fetch did not know it.
func TestJWKSRefreshOnUnknownKid(t *testing.T) {
	t.Parallel()
	old, err := authtest.New()
	if err != nil {
		t.Fatalf("authtest.New: %v", err)
	}
	oldJWKS, err := old.JWKS()
	if err != nil {
		t.Fatalf("JWKS: %v", err)
	}
	srv := newJWKS(t, oldJWKS)
	v := newVerifier(t, srv, authtest.DefaultIssuer)

	// Prime the cache with the old key.
	first, err := old.Mint(claims(), authtest.Options{})
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	if _, err := v.Verify(context.Background(), first); err != nil {
		t.Fatalf("Verify with the old key: %v", err)
	}

	// Rotate the published key, then present a token signed by the new one.
	rotated, err := authtest.New()
	if err != nil {
		t.Fatalf("authtest.New: %v", err)
	}
	rotatedJWKS, err := rotated.JWKS()
	if err != nil {
		t.Fatalf("JWKS: %v", err)
	}
	srv.set(rotatedJWKS)

	second, err := rotated.Mint(claims(), authtest.Options{})
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	if _, err := v.Verify(context.Background(), second); err != nil {
		t.Fatalf("Verify after the rotation: %v", err)
	}
}

// TestRefreshIsRateLimited proves an unknown kid does not turn every request
// into a JWKS fetch: the second unknown kid within a minute finds the cached
// set and is refused without asking the issuer again.
func TestRefreshIsRateLimited(t *testing.T) {
	t.Parallel()
	iss, err := authtest.New()
	if err != nil {
		t.Fatalf("authtest.New: %v", err)
	}
	jwks, err := iss.JWKS()
	if err != nil {
		t.Fatalf("JWKS: %v", err)
	}

	var fetches atomic.Int64
	body := jwks
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fetches.Add(1)
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	v := authn.NewVerifier(srv.URL, authtest.DefaultIssuer, authn.Audience, authn.NewMemoryReplayCache())

	unknown := func(t *testing.T) string {
		t.Helper()
		raw, err := iss.Mint(claims(), authtest.Options{KeyID: "unknown-kid"})
		if err != nil {
			t.Fatalf("Mint: %v", err)
		}
		return raw
	}
	for i := 0; i < 3; i++ {
		if _, err := v.Verify(context.Background(), unknown(t)); !errors.Is(err, authn.ErrInvalidToken) {
			t.Fatalf("Verify %d error = %v, want ErrInvalidToken", i, err)
		}
	}
	// One initial load and at most one refresh.
	if got := fetches.Load(); got > 2 {
		t.Errorf("JWKS fetches = %d, want at most 2", got)
	}
}
