package natsx_test

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/tenancy"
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
	var zero tenancy.Key
	if _, err := natsx.WorkspaceBucket(context.Background(), js, zero, nil); err == nil {
		t.Fatal("want error for a zero tenant key")
	}
}

func TestWorkspaceBucketCreatesAndReuses(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	_, js := testenv.NATS(t)
	km := testKeys(t)
	key := tenancy.KeyFor("https://issuer.test", "t1")
	b1, err := natsx.WorkspaceBucket(ctx, js, key, km)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b1.Put(ctx, key, "th1", "k", strings.NewReader("v")); err != nil {
		t.Fatal(err)
	}
	b2, err := natsx.WorkspaceBucket(ctx, js, key, km)
	if err != nil {
		t.Fatal(err)
	}
	rc, err := b2.Get(ctx, key, "th1", "k")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	defer func() { _ = rc.Close() }()
	got, err := io.ReadAll(rc)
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
	for _, name := range []string{"RUN_EVENTS", "SANDBOX_SESSIONS", "SANDBOX_RESULTS", "AUDIT_EVENTS"} {
		if _, err := js.Stream(context.Background(), name); err != nil {
			t.Errorf("stream %s: %v", name, err)
		}
	}
	for _, bucket := range []string{natsx.KVSandboxNodes, natsx.KVControls, natsx.KVAppCancels, natsx.KVIssuers, natsx.KVModelCatalog, natsx.KVWatchLeases, natsx.KVToolProviders, natsx.KVWorkspaceStaging} {
		if _, err := js.KeyValue(context.Background(), bucket); err != nil {
			t.Errorf("kv %s: %v", bucket, err)
		}
	}
	// The core owns the durable sandbox consumer; nodes only look it up.
	if _, err := js.Consumer(context.Background(), natsx.StreamSandboxSessions, natsx.SandboxConsumer); err != nil {
		t.Errorf("consumer %s: %v", natsx.SandboxConsumer, err)
	}
}

func TestWorkspaceStagingRegistryExpires(t *testing.T) {
	t.Setenv("WORKSPACE_TTL", "24h")
	t.Setenv("STAGING_ORPHAN_MAX_AGE", "2h")
	_, js := testenv.NATS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := natsx.EnsureStreams(ctx, js, 1); err != nil {
		t.Fatal(err)
	}
	stream, err := js.Stream(ctx, "KV_"+natsx.KVWorkspaceStaging)
	if err != nil {
		t.Fatal(err)
	}
	info, err := stream.Info(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := natsx.DefaultWorkspaceTTL + 26*time.Hour
	if info.Config.MaxAge != want {
		t.Fatalf("staging registry MaxAge = %v, want %v", info.Config.MaxAge, want)
	}
}

// TestAuditEventsStream pins the retention stream's contract: it carries every
// audit subject, keeps thirty days by default and deduplicates for a day.
func TestAuditEventsStream(t *testing.T) {
	t.Parallel()

	_, js := testenv.NATS(t)
	stream, err := js.Stream(context.Background(), natsx.StreamAuditEvents)
	if err != nil {
		t.Fatalf("stream %s: %v", natsx.StreamAuditEvents, err)
	}
	info, err := stream.Info(context.Background())
	if err != nil {
		t.Fatalf("info: %v", err)
	}
	cfg := info.Config
	if want := []string{"audit.>"}; len(cfg.Subjects) != 1 || cfg.Subjects[0] != want[0] {
		t.Errorf("subjects = %v, want %v", cfg.Subjects, want)
	}
	if cfg.Storage != jetstream.FileStorage {
		t.Errorf("storage = %v, want file storage", cfg.Storage)
	}
	if cfg.Replicas != 1 {
		t.Errorf("replicas = %d, want 1 in tests", cfg.Replicas)
	}
	if want := 720 * time.Hour; cfg.MaxAge != want {
		t.Errorf("MaxAge = %v, want %v", cfg.MaxAge, want)
	}
	if want := 24 * time.Hour; cfg.Duplicates != want {
		t.Errorf("Duplicates = %v, want %v", cfg.Duplicates, want)
	}
}

// TestWatchLeasesBucket pins the watch-lease bucket's shape: keys expire after
// the short lease TTL and only one value per key is kept.
func TestWatchLeasesBucket(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	kv, err := js.KeyValue(context.Background(), natsx.KVWatchLeases)
	if err != nil {
		t.Fatalf("watch leases bucket: %v", err)
	}
	status, err := kv.Status(context.Background())
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if status.Config().TTL != natsx.WatchLeaseTTL {
		t.Errorf("TTL = %v, want %v", status.Config().TTL, natsx.WatchLeaseTTL)
	}
	if status.Config().History != 1 {
		t.Errorf("History = %d, want 1", status.Config().History)
	}
}

// TestThreadEndsBucketDisallowsDirectGet proves the threadends tombstone
// bucket serves reads only through the stream leader: direct get may answer
// from a lagging replica, so an Ended check right after end_thread could read
// stale and let a revived thread through. Other buckets keep direct reads, and
// re-running EnsureStreams does not turn them back on.
func TestThreadEndsBucketDisallowsDirectGet(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	_, js := testenv.NATS(t)
	if err := natsx.EnsureStreams(ctx, js, 1); err != nil {
		t.Fatal(err)
	}
	stream, err := js.Stream(ctx, "KV_"+natsx.KVThreadEnds)
	if err != nil {
		t.Fatalf("threadends stream: %v", err)
	}
	cfg := stream.CachedInfo().Config
	if cfg.AllowDirect {
		t.Errorf("threadends AllowDirect = true, want false")
	}
	if cfg.MaxMsgsPerSubject != 1 || cfg.MaxAge != 0 || !cfg.DenyDelete || !cfg.AllowRollup || cfg.Discard != jetstream.DiscardNew {
		t.Errorf("threadends config = %+v, want a KV bucket with history 1, no MaxAge", cfg)
	}
	if len(cfg.Subjects) != 1 || cfg.Subjects[0] != "$KV."+natsx.KVThreadEnds+".>" {
		t.Errorf("threadends subjects = %v", cfg.Subjects)
	}
	kv, err := js.KeyValue(ctx, natsx.KVThreadEnds)
	if err != nil {
		t.Fatalf("threadends KeyValue: %v", err)
	}
	if _, err := kv.Create(ctx, "k1", []byte("v")); err != nil {
		t.Fatalf("threadends Create: %v", err)
	}
	if entry, err := kv.Get(ctx, "k1"); err != nil || string(entry.Value()) != "v" {
		t.Fatalf("threadends Get = %v, %v", entry, err)
	}
	// A bucket created earlier through the KV API (direct get on) is turned
	// off by the next EnsureStreams, keeping its tombstones.
	if _, err := js.CreateOrUpdateKeyValue(ctx, jetstream.KeyValueConfig{
		Bucket: natsx.KVThreadEnds, History: 1, Storage: jetstream.FileStorage, Replicas: 1,
	}); err != nil {
		t.Fatalf("recreate threadends through the KV API: %v", err)
	}
	if err := natsx.EnsureStreams(ctx, js, 1); err != nil {
		t.Fatalf("EnsureStreams over a KV-created bucket: %v", err)
	}
	stream, err = js.Stream(ctx, "KV_"+natsx.KVThreadEnds)
	if err != nil {
		t.Fatalf("threadends stream after upgrade: %v", err)
	}
	if stream.CachedInfo().Config.AllowDirect {
		t.Errorf("threadends AllowDirect after upgrade = true, want false")
	}
	if entry, err := kv.Get(ctx, "k1"); err != nil || string(entry.Value()) != "v" {
		t.Fatalf("threadends Get after upgrade = %v, %v", entry, err)
	}
	controls, err := js.Stream(ctx, "KV_"+natsx.KVControls)
	if err != nil {
		t.Fatalf("controls stream: %v", err)
	}
	if !controls.CachedInfo().Config.AllowDirect {
		t.Errorf("controls AllowDirect = false, want unchanged (true)")
	}
}
