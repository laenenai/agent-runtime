package main

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/skills"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// TestWithSkillStore (R3 Task 15): the shared skill store wraps the source
// only when a key manager and its own NATS connection are configured;
// otherwise the source is used alone, exactly as before.
func TestWithSkillStore(t *testing.T) {
	cache, err := skills.NewCache(t.TempDir(), 1<<20)
	if err != nil {
		t.Fatalf("NewCache: %v", err)
	}
	src := skills.NewSignedURLSource(skills.SourceConfig{Cache: cache})
	js := testenv.SkillStoreNATS(t)

	if got := withSkillStore(src, cache, js, nil); got != skills.Source(src) {
		t.Errorf("without keys = %T, want the source unchanged", got)
	}
	if got := withSkillStore(src, cache, nil, testenv.Keys(t)); got != skills.Source(src) {
		t.Errorf("without the skill store connection = %T, want the source unchanged", got)
	}
	if _, ok := withSkillStore(src, cache, js, testenv.Keys(t)).(*skills.StoredSource); !ok {
		t.Error("with keys and a connection: the source is not behind the shared store")
	}
}

// TestSkillStoreConnection (R3 Task 15, I6): the skill store's connection is
// its own identity in the SKILLS account, configured like the main one
// (SKILL_STORE_NATS_CREDS, or SKILL_STORE_NATS_USER and _PASSWORD in
// development). Unconfigured, production refuses to start and development
// runs without the store.
func TestSkillStoreConnection(t *testing.T) {
	dev := testenv.NATSDevConfig(t)
	base := natsx.Options{URL: dev.Server.ClientURL(), CAFile: dev.CAFile}

	t.Run("unconfigured development", func(t *testing.T) {
		t.Setenv("SKILL_STORE_NATS_CREDS", "")
		t.Setenv("SKILL_STORE_NATS_USER", "")
		nc, js, err := skillStoreConnection(false, base)
		if err != nil || nc != nil || js != nil {
			t.Fatalf("development without config = %v, %v, %v; want no store and no error", nc, js, err)
		}
	})
	t.Run("unconfigured production", func(t *testing.T) {
		t.Setenv("SKILL_STORE_NATS_CREDS", "")
		t.Setenv("SKILL_STORE_NATS_USER", "")
		if _, _, err := skillStoreConnection(true, base); err == nil || !strings.Contains(err.Error(), "SKILL_STORE_NATS") {
			t.Fatalf("production without config = %v, want a startup error naming SKILL_STORE_NATS_*", err)
		}
	})
	t.Run("configured", func(t *testing.T) {
		t.Setenv("SKILL_STORE_NATS_CREDS", "")
		t.Setenv("SKILL_STORE_NATS_USER", testenv.SkillStoreUser)
		t.Setenv("SKILL_STORE_NATS_PASSWORD", "dev-runtime-skills-password")
		nc, js, err := skillStoreConnection(true, base)
		if err != nil {
			t.Fatalf("configured: %v", err)
		}
		t.Cleanup(nc.Close)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		tk := tenancy.KeyFor("https://issuer.test", "t1")
		if _, err := natsx.SkillBucket(ctx, js, tk, testenv.Keys(t)); err != nil {
			t.Fatalf("skill bucket over the skill store connection: %v", err)
		}
		// The bucket is in the SKILLS account, not the runtime's core one.
		core, err := jetstream.New(dev.Connect(t, "runtime"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := core.ObjectStore(ctx, natsx.SkillBucketName(tk)); err == nil {
			t.Error("the core runtime identity sees the skill bucket")
		}
	})
}
