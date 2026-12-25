package natsx

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/keyring"
	"github.com/laenenai/agent-runtime/internal/keyring/keymanager/local"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// This file pins the fail-safe behind every runtime-side object-store Put: a
// Put whose success acknowledgement does not leave the object's chunks in the
// stream must never become a visible, "completed" object. The lab incident of
// 2026-12-25 (pn55) was exactly that: NATS dropped ws chunk publishes while
// the object's meta still recorded the intended size, the staged finalize
// reported success, and the staging purge then destroyed the only copy. The
// tests are internal because the fault injection runs through the package's
// putVerifyTestHook.

// putVerifyServer starts an in-process JetStream server private to t. A
// positive maxBuffered sets the per-stream ingest buffer the lab sizes through
// jetstream.max_buffered_size in deploy/k8s/sandboxd/nats.conf (server option
// StreamMaxBufferedSize; lab commit 92a019c raised the lab's to 640M after
// its 128 MiB default dropped finalize bursts).
func putVerifyServer(t *testing.T, maxBuffered int64) jetstream.JetStream {
	t.Helper()
	opts := &server.Options{
		Host: "127.0.0.1", Port: -1, JetStream: true, StoreDir: t.TempDir(), NoLog: true, NoSigs: true,
	}
	if maxBuffered > 0 {
		opts.StreamMaxBufferedSize = maxBuffered
	}
	srv, err := server.NewServer(opts)
	if err != nil {
		t.Fatal(err)
	}
	go srv.Start()
	if !srv.ReadyForConnections(10 * time.Second) {
		t.Fatal("NATS server not ready")
	}
	t.Cleanup(srv.Shutdown)
	nc, err := nats.Connect(srv.ClientURL())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	js, err := jetstream.New(nc)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := EnsureStreams(ctx, js, 1); err != nil {
		t.Fatal(err)
	}
	return js
}

// putVerifyEnv is one tenant's core and node workspace views over a private
// in-process server.
type putVerifyEnv struct {
	js     jetstream.JetStream
	core   *SealedStore
	node   *SealedStore
	tenant tenancy.Key
}

func newPutVerifyEnv(t *testing.T, maxBuffered int64) *putVerifyEnv {
	t.Helper()
	js := putVerifyServer(t, maxBuffered)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	km := putVerifyKeys(ctx, t)
	tk := tenancy.KeyFor("https://issuer.test", "putverify")
	core, err := WorkspaceBucket(ctx, js, tk, km)
	if err != nil {
		t.Fatal(err)
	}
	dek, wrapped, err := core.ThreadKey(ctx, "th1")
	if err != nil {
		t.Fatal(err)
	}
	base, err := WorkspaceBucket(ctx, js, tk, nil)
	if err != nil {
		t.Fatal(err)
	}
	node, err := base.WithSessionKey("th1", "claim1", dek, wrapped)
	if err != nil {
		t.Fatal(err)
	}
	return &putVerifyEnv{js: js, core: core, node: node, tenant: tk}
}

// putVerifyKeys builds the in-process key manager a core-side store needs
// (testenv cannot be imported from this internal test package).
func putVerifyKeys(ctx context.Context, t *testing.T) keyring.KeyManager {
	t.Helper()
	root := make([]byte, local.MinRootKeyLen)
	if _, err := rand.Read(root); err != nil {
		t.Fatal(err)
	}
	km, err := local.Open(ctx, local.Config{RootKey: root, Store: local.NewMemKEKStore()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = km.Close() })
	return km
}

// wsBucketName is the tenant's workspace bucket name, as the store derives it.
func (e *putVerifyEnv) wsBucketName() string { return "ws-" + e.tenant.String() }

// stagingBucketName is the tenant's staging bucket name.
func (e *putVerifyEnv) stagingBucketName() string { return "stage-" + e.tenant.String() }

// rawStore opens the raw object store of one bucket, so the assertions read
// the stored meta and chunk counts directly rather than through the store
// under test.
func (e *putVerifyEnv) rawStore(t *testing.T, bucket string) jetstream.ObjectStore {
	t.Helper()
	store, err := e.js.ObjectStore(context.Background(), bucket)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

// storedChunkMessages counts the chunk messages the stream holds under one
// object NUID's chunk subject, through the same subject-filtered stream info
// the verification uses.
func (e *putVerifyEnv) storedChunkMessages(t *testing.T, bucket, nuid string) uint64 {
	t.Helper()
	if !ValidID(nuid) {
		t.Fatalf("test bug: invalid chunk id %q", nuid)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := e.js.Stream(ctx, "OBJ_"+bucket)
	if err != nil {
		t.Fatal(err)
	}
	subject := "$O." + bucket + ".C." + nuid
	info, err := stream.Info(ctx, jetstream.WithSubjectFilter(subject))
	if err != nil {
		t.Fatal(err)
	}
	return info.State.Subjects[subject]
}

// armPutVerifyHook installs a hook that deletes every chunk message of the
// named bucket's objects between the Put and its verification: the hollow
// object the lab's dropped publishes left, without needing the server to
// drop anything. It returns the function that disarms the hook again; the
// previous hook (if any) is also restored on cleanup.
func armPutVerifyHook(t *testing.T, bucket string) (disarm func()) {
	t.Helper()
	previous := putVerifyTestHook
	putVerifyTestHook = func(ctx context.Context, js jetstream.JetStream, b string, info *jetstream.ObjectInfo) {
		if b != bucket || info == nil || info.NUID == "" {
			return
		}
		stream, err := js.Stream(ctx, "OBJ_"+b)
		if err != nil {
			t.Errorf("hollow hook: open stream: %v", err)
			return
		}
		if err := stream.Purge(ctx, jetstream.WithPurgeSubject("$O."+b+".C."+info.NUID)); err != nil {
			t.Errorf("hollow hook: purge chunks: %v", err)
		}
	}
	var once bool
	disarm = func() {
		if !once {
			once = true
			putVerifyTestHook = previous
		}
	}
	t.Cleanup(disarm)
	return disarm
}

// metricRecorder installs the telemetry test reader every package outside
// telemetry uses to observe recorded metrics, and returns the collect
// snapshot of every data point so far.
func metricRecorder(t *testing.T) func() []telemetry.TestMetricPoint {
	t.Helper()
	collect, restore := telemetry.InstallTestMetricReader()
	t.Cleanup(restore)
	return collect
}

// putVerifyMetricValue returns the recorded total of
// agentruntime.natsx.put_verify_failed and the reason label it carried, or
// (0, "") when the metric was never recorded.
func putVerifyMetricValue(points []telemetry.TestMetricPoint) (int64, string) {
	for _, point := range points {
		if point.Name != "agentruntime.natsx.put_verify_failed" {
			continue
		}
		return point.Value, point.Labels["reason"]
	}
	return 0, ""
}

// TestPutTinyIngestBufferFailsSafe reproduces the lab's condition on the
// smallest scale: the server option behind deploy/k8s/sandboxd/nats.conf's
// jetstream.max_buffered_size (StreamMaxBufferedSize) is sized below one
// 128 KiB object chunk, so every chunk publish of a multi-megabyte object is
// refused while the stream ingest queue is full. The fail-safe contract under
// test: Put either reports the failure, or reports success only for an object
// whose chunks the stream actually holds — never a hollow success.
func TestPutTinyIngestBufferFailsSafe(t *testing.T) {
	env := newPutVerifyEnv(t, 64*1024)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	const name = "uploads/overflow"
	payload := bytes.Repeat([]byte("tiny-ingest-buffer"), (8<<20)/len("tiny-ingest-buffer")+1)
	info, err := env.core.Put(ctx, env.tenant, "th1", name, bytes.NewReader(payload))
	t.Logf("Put of %d bytes against a 64 KiB ingest buffer: err=%v info=%+v", len(payload), err, info)

	if err == nil {
		// Put claimed success. Then the object must be whole: the meta's
		// chunk count must match the messages the stream holds on the
		// object's chunk subject. The comparison is done directly here so
		// this diagnostic does not depend on the runtime's own check.
		raw := env.rawStore(t, env.wsBucketName())
		meta, minfo := raw.GetInfo(ctx, name)
		if minfo != nil {
			t.Fatalf("Put succeeded but no object meta exists: %v", minfo)
		}
		held := env.storedChunkMessages(t, env.wsBucketName(), meta.NUID)
		t.Logf("meta claims %d chunks and %d bytes; the stream holds %d chunk messages", meta.Chunks, meta.Size, held)
		if held != uint64(meta.Chunks) {
			t.Fatalf("hollow Put accepted: meta claims %d chunks, stream holds %d", meta.Chunks, held)
		}
		if info.Size != int64(len(payload)) {
			t.Fatalf("Put reported %d plaintext bytes, want %d", info.Size, len(payload))
		}
		return
	}

	// Put reported the failure. Then no visible object may exist: nothing
	// half-written may read as a completed upload. The workspace stream
	// holds exactly the thread key marker's meta message.
	if errors.Is(err, ErrPutIncomplete) {
		t.Logf("Put failed closed by the runtime's verification: %v", err)
	} else {
		t.Logf("Put failed with the surfaced server error: %v", err)
	}
	rc, gerr := env.core.Get(ctx, env.tenant, "th1", name)
	if gerr == nil {
		_ = rc.Close()
		t.Fatal("a refused Put left a readable object")
	}
	raw := env.rawStore(t, env.wsBucketName())
	if _, werr := raw.GetInfo(ctx, name); !errors.Is(werr, jetstream.ErrObjectNotFound) {
		t.Fatalf("a refused Put left an object meta: %v", werr)
	}
	stream, serr := env.js.Stream(ctx, "OBJ_"+env.wsBucketName())
	if serr != nil {
		t.Fatal(serr)
	}
	sinfo, serr := stream.Info(ctx)
	if serr != nil {
		t.Fatal(serr)
	}
	t.Logf("workspace stream holds %d message after the refused Put (1 is the thread key marker's meta)", sinfo.State.Msgs)
	if sinfo.State.Msgs != 1 {
		t.Fatalf("a refused Put left %d messages in the workspace stream, want 1 (the marker meta)", sinfo.State.Msgs)
	}
}

// TestFinalizeStagedRefusesHollowCopy is the red/green test of the fail-safe
// verification on the finalize path: a copy whose chunks the stream does not
// hold must fail the finalize transiently, keep the staged chunks intact, and
// never become the session's completed object; the bridge's redelivery then
// succeeds.
func TestFinalizeStagedRefusesHollowCopy(t *testing.T) {
	env := newPutVerifyEnv(t, 0)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	collect := metricRecorder(t)

	const name = "outputs/s1/hollow.log"
	payload := bytes.Repeat([]byte("hollow-copy"), (300<<10)/len("hollow-copy")+1)
	staged, err := env.node.Put(ctx, env.tenant, "th1", name, bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("node stage: %v", err)
	}
	claim := strings.Split(staged.Staged.Staging, "/")[2]
	stagingBucket := env.stagingBucketName()

	// Delete the copied object's chunk messages between the runtime's Put
	// and its verification: the hollow object the lab's dropped publishes
	// left behind.
	disarm := armPutVerifyHook(t, env.wsBucketName())

	err = env.core.FinalizeStaged(ctx, env.tenant, "th1", "claim1", staged.Staged)
	if !errors.Is(err, ErrPutIncomplete) {
		t.Fatalf("hollow finalize = %v, want ErrPutIncomplete", err)
	}
	if errors.Is(err, ErrObjectDigest) {
		t.Fatalf("hollow finalize misclassified as a digest refusal: %v", err)
	}

	// The refusal is transient: the staged chunks stay intact, so the
	// redelivery can copy the object again.
	if held := env.storedChunkMessages(t, stagingBucket, claim); held != uint64(staged.Staged.Chunks) {
		t.Fatalf("refused finalize lost staged chunks: held %d, want %d", held, staged.Staged.Chunks)
	}
	// No half-written object may remain visible in the workspace.
	ws := env.rawStore(t, env.wsBucketName())
	if _, werr := ws.GetInfo(ctx, name); !errors.Is(werr, jetstream.ErrObjectNotFound) {
		t.Fatalf("hollow copy remained a visible object: %v", werr)
	}

	// The failure was observed once, with the reason label only.
	if value, reason := putVerifyMetricValue(collect()); value != 1 || reason != string(telemetry.PutVerifyChunkCount) {
		t.Fatalf("put_verify_failed = %d (%q), want 1 (%q)", value, reason, telemetry.PutVerifyChunkCount)
	}

	// The bridge's redelivery retries the same result and must succeed.
	disarm()
	if err := env.core.FinalizeStaged(ctx, env.tenant, "th1", "claim1", staged.Staged); err != nil {
		t.Fatalf("redelivery after refused hollow copy: %v", err)
	}
	rc, err := env.core.Get(ctx, env.tenant, "th1", name)
	if err != nil {
		t.Fatalf("read re-finalized object: %v", err)
	}
	got, rerr := io.ReadAll(rc)
	if cerr := rc.Close(); rerr == nil {
		rerr = cerr
	}
	if rerr != nil {
		t.Fatalf("read re-finalized body: %v", rerr)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("re-finalized object = %d bytes, want the staged %d bytes", len(got), len(payload))
	}
}

// TestPutRefusesHollowObject is the same fail-safe on the core-side upload
// path: a Put whose chunks the stream does not hold must refuse the upload
// and leave no object behind.
func TestPutRefusesHollowObject(t *testing.T) {
	env := newPutVerifyEnv(t, 0)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	const name = "uploads/hollow"
	payload := bytes.Repeat([]byte("hollow-upload"), (300<<10)/len("hollow-upload")+1)
	armPutVerifyHook(t, env.wsBucketName())

	info, err := env.core.Put(ctx, env.tenant, "th1", name, bytes.NewReader(payload))
	if !errors.Is(err, ErrPutIncomplete) {
		t.Fatalf("hollow upload = %v, want ErrPutIncomplete", err)
	}
	if info.Name != "" {
		t.Fatalf("hollow upload returned object info: %+v", info)
	}
	ws := env.rawStore(t, env.wsBucketName())
	if _, werr := ws.GetInfo(ctx, name); !errors.Is(werr, jetstream.ErrObjectNotFound) {
		t.Fatalf("hollow upload left an object meta: %v", werr)
	}
}

// TestSkillPutRefusesHollowObject applies the same verification to the shared
// skill store's Put: a hollow bundle must not become the stored object a
// node's next skill load would read.
func TestSkillPutRefusesHollowObject(t *testing.T) {
	env := newPutVerifyEnv(t, 0)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	store, err := SkillBucket(ctx, env.js, env.tenant, putVerifyKeys(ctx, t))
	if err != nil {
		t.Fatal(err)
	}
	bucket := SkillBucketName(env.tenant)
	hash := "sha256:" + strings.Repeat("ab", 32)
	data := bytes.Repeat([]byte("skill-bundle"), (300<<10)/len("skill-bundle")+1)
	disarm := armPutVerifyHook(t, bucket)

	if err := store.Put(ctx, env.tenant, hash, data, int64(len(data))); !errors.Is(err, ErrPutIncomplete) {
		t.Fatalf("hollow skill put = %v, want ErrPutIncomplete", err)
	}
	if _, serr := store.Stat(ctx, env.tenant, hash); !errors.Is(serr, jetstream.ErrObjectNotFound) {
		t.Fatalf("hollow skill put left a stored object: %v", serr)
	}

	// Without the fault, the same bundle stores and reads back whole.
	disarm()
	if err := store.Put(ctx, env.tenant, hash, data, int64(len(data))); err != nil {
		t.Fatalf("whole skill put: %v", err)
	}
	got, read, gerr := store.Get(ctx, env.tenant, hash, 1<<20)
	if gerr != nil {
		t.Fatalf("read stored skill bundle: %v", gerr)
	}
	if !bytes.Equal(got, data) || read.PlaintextBytes != int64(len(data)) {
		t.Fatalf("stored skill bundle does not round-trip: %d bytes, meta %d", len(got), read.PlaintextBytes)
	}
}

// TestPutVerifyCost500MiB measures the verification's cost on a 500 MiB
// object: the lab's finalize size. The check is one subject-filtered stream
// info, so the cost must not scale with the object.
func TestPutVerifyCost500MiB(t *testing.T) {
	if testing.Short() {
		t.Skip("500 MiB verification measurement")
	}
	env := newPutVerifyEnv(t, 0)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	const name = "outputs/cost-500mib"
	payload := bytes.Repeat([]byte("verify-cost-500mib"), (500<<20)/len("verify-cost-500mib")+1)
	payload = payload[:500<<20]

	putStarted := time.Now()
	if _, err := env.core.Put(ctx, env.tenant, "th1", name, bytes.NewReader(payload)); err != nil {
		t.Fatalf("put 500 MiB: %v", err)
	}
	putDuration := time.Since(putStarted)

	ws := env.rawStore(t, env.wsBucketName())
	info, err := ws.GetInfo(ctx, name)
	if err != nil {
		t.Fatal(err)
	}
	verifyStarted := time.Now()
	if err := verifyStoredObject(ctx, env.js, env.wsBucketName(), info); err != nil {
		t.Fatalf("verify 500 MiB object: %v", err)
	}
	verifyDuration := time.Since(verifyStarted)
	t.Logf("500 MiB object: put %s, chunk-count verification %s (%d chunks)", putDuration, verifyDuration, info.Chunks)
	if verifyDuration > 5*time.Second {
		t.Fatalf("verification of a 500 MiB object took %s; it must be one stream info, not a read-back", verifyDuration)
	}
}
