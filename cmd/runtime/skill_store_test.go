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
		nc, js, err := skillStoreConnection(context.Background(), false, base)
		if err != nil || nc != nil || js != nil {
			t.Fatalf("development without config = %v, %v, %v; want no store and no error", nc, js, err)
		}
	})
	t.Run("unconfigured production", func(t *testing.T) {
		t.Setenv("SKILL_STORE_NATS_CREDS", "")
		t.Setenv("SKILL_STORE_NATS_USER", "")
		if _, _, err := skillStoreConnection(context.Background(), true, base); err == nil || !strings.Contains(err.Error(), "SKILL_STORE_NATS") {
			t.Fatalf("production without config = %v, want a startup error naming SKILL_STORE_NATS_*", err)
		}
	})
	t.Run("configured", func(t *testing.T) {
		t.Setenv("SKILL_STORE_NATS_CREDS", "")
		t.Setenv("SKILL_STORE_NATS_USER", testenv.SkillStoreUser)
		t.Setenv("SKILL_STORE_NATS_PASSWORD", "dev-runtime-skills-password")
		nc, js, err := skillStoreConnection(context.Background(), false, base)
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

// TestSkillStoreConnectionProduction (Kin review B): with
// RUNTIME_ENV=production the skill store connection must use a credentials
// file, and must really be in another account: it may not see the runtime's
// RUN_EVENTS stream. A correct setup (operator-mode server, SKILLS creds)
// starts.
func TestSkillStoreConnectionProduction(t *testing.T) {
	op := testenv.NATSOperator(t)
	base := natsx.Options{URL: op.URL}
	km := testenv.Keys(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)

	// The core account has the runtime's streams, as at startup.
	core, err := natsx.Connect(natsx.Options{URL: op.URL, Name: "runtime", CredsFile: op.CoreCreds})
	if err != nil {
		t.Fatalf("core connect: %v", err)
	}
	t.Cleanup(core.Close)
	cjs, err := jetstream.New(core)
	if err != nil {
		t.Fatal(err)
	}
	if err := natsx.EnsureStreams(ctx, cjs, 1); err != nil {
		t.Fatalf("ensure streams: %v", err)
	}

	t.Run("password refused", func(t *testing.T) {
		t.Setenv("SKILL_STORE_NATS_CREDS", "")
		t.Setenv("SKILL_STORE_NATS_USER", "runtime-skills")
		t.Setenv("SKILL_STORE_NATS_PASSWORD", "x")
		if _, _, err := skillStoreConnection(ctx, true, base); err == nil || !strings.Contains(err.Error(), "SKILL_STORE_NATS_CREDS") {
			t.Fatalf("production with a password = %v, want a refusal requiring SKILL_STORE_NATS_CREDS", err)
		}
	})
	t.Run("core account refused", func(t *testing.T) {
		t.Setenv("SKILL_STORE_NATS_CREDS", op.CoreCreds)
		t.Setenv("SKILL_STORE_NATS_USER", "")
		t.Setenv("SKILL_STORE_NATS_PASSWORD", "")
		if _, _, err := skillStoreConnection(ctx, true, base); err == nil || !strings.Contains(err.Error(), natsx.StreamRunEvents) {
			t.Fatalf("production in the core account = %v, want a refusal naming %s", err, natsx.StreamRunEvents)
		}
	})
	t.Run("skills account starts", func(t *testing.T) {
		t.Setenv("SKILL_STORE_NATS_CREDS", op.SkillsCreds)
		t.Setenv("SKILL_STORE_NATS_USER", "")
		t.Setenv("SKILL_STORE_NATS_PASSWORD", "")
		nc, js, err := skillStoreConnection(ctx, true, base)
		if err != nil {
			t.Fatalf("production with SKILLS creds: %v", err)
		}
		t.Cleanup(nc.Close)
		tk := tenancy.KeyFor("https://issuer.test", "t1")
		if _, err := natsx.SkillBucket(ctx, js, tk, km); err != nil {
			t.Fatalf("skill bucket: %v", err)
		}
	})
}

// TestSkillLoadMemory (Kin review A): SKILL_LOAD_MEMORY_BYTES sizes the
// node-wide load budget; unset is the default, malformed is a startup error.
func TestSkillLoadMemory(t *testing.T) {
	t.Setenv("SKILL_LOAD_MEMORY_BYTES", "")
	if n, err := skillLoadMemory(); err != nil || n != skills.DefaultLoadMemoryBytes {
		t.Errorf("unset = %d, %v; want the default", n, err)
	}
	t.Setenv("SKILL_LOAD_MEMORY_BYTES", "1048576")
	if n, err := skillLoadMemory(); err != nil || n != 1<<20 {
		t.Errorf("1048576 = %d, %v", n, err)
	}
	for _, bad := range []string{"0", "-1", "lots"} {
		t.Setenv("SKILL_LOAD_MEMORY_BYTES", bad)
		if _, err := skillLoadMemory(); err == nil {
			t.Errorf("SKILL_LOAD_MEMORY_BYTES=%q accepted", bad)
		}
	}
}
