package natsx_test

import (
	"context"
	"strings"
	"testing"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

func TestValidID(t *testing.T) {
	t.Parallel()
	for _, s := range []string{"abc", "A-1_b", strings.Repeat("x", 64)} {
		if !natsx.ValidID(s) {
			t.Errorf("want valid: %q", s)
		}
	}
	for _, s := range []string{"", "a.b", "a*", "a>", "a b", "a/b", strings.Repeat("x", 65)} {
		if natsx.ValidID(s) {
			t.Errorf("want invalid: %q", s)
		}
	}
}

func TestWorkspaceBucketRejectsBadTenant(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	if _, err := natsx.WorkspaceBucket(context.Background(), js, "a.b"); err == nil {
		t.Fatal("want error for invalid tenant")
	}
}

func TestWorkspaceBucketCreatesAndReuses(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	_, js := testenv.NATS(t)
	b1, err := natsx.WorkspaceBucket(ctx, js, "t1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b1.PutBytes(ctx, "k", []byte("v")); err != nil {
		t.Fatal(err)
	}
	b2, err := natsx.WorkspaceBucket(ctx, js, "t1")
	if err != nil {
		t.Fatal(err)
	}
	got, err := b2.GetBytes(ctx, "k")
	if err != nil || string(got) != "v" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestEnsureStreamsIdempotent(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t) // already ensured once by testenv
	if err := natsx.EnsureStreams(context.Background(), js, 1); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"RUN_EVENTS", "SANDBOX_SESSIONS", "SANDBOX_RESULTS"} {
		if _, err := js.Stream(context.Background(), name); err != nil {
			t.Errorf("stream %s: %v", name, err)
		}
	}
	if _, err := js.KeyValue(context.Background(), "sandbox_nodes"); err != nil {
		t.Errorf("kv sandbox_nodes: %v", err)
	}
}
