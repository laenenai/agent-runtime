package authn_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/authn/authtest"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// claims is a complete, valid run token's claims. E-6 removed every verifier
// that accepted one; the value exists for the redaction proof below, which pins
// that no rendering of a claims value can carry a skill's URL into a log line.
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

// TestReplayRejectedAcrossReplicas is the review-focus case: two API gateway
// replicas share the NATS KV bucket, so a token's jti accepted at one is seen
// as used by the other. E-6 removed the run-token verifier that once framed
// this; the shared bucket is the property that survives, so the proof works at
// the cache's own level.
func TestReplayRejectedAcrossReplicas(t *testing.T) {
	_, js := testenv.NATS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	replicaA, err := authn.NewNATSReplayCache(ctx, js, 1)
	if err != nil {
		t.Fatalf("NewNATSReplayCache (A): %v", err)
	}
	replicaB, err := authn.NewNATSReplayCache(ctx, js, 1)
	if err != nil {
		t.Fatalf("NewNATSReplayCache (B): %v", err)
	}

	until := time.Now().Add(time.Minute)
	seen, err := replicaA.Seen(ctx, "jti-replica", until)
	if err != nil || seen {
		t.Fatalf("replica A's first Seen = %v, %v; want false, nil", seen, err)
	}
	seen, err = replicaB.Seen(ctx, "jti-replica", until)
	if err != nil || !seen {
		t.Fatalf("replica B's Seen = %v, %v; want true, nil: the replicas must share one bucket", seen, err)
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
	nc := dev.Connect(t, "apigw")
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
