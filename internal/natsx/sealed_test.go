package natsx_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/keyring"
	"github.com/laenenai/agent-runtime/internal/keyring/keymanager/local"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// testKeys returns a key manager with a fixed root key and an in-memory KEK
// store. It is the same keyring port OpenBao transit implements, without a
// container, so the envelope-encryption tests run in the fast suite.
func testKeys(t *testing.T) keyring.KeyManager {
	t.Helper()
	return testKeysContext(context.Background(), t)
}

func testKeysContext(ctx context.Context, t *testing.T) keyring.KeyManager {
	t.Helper()
	km, err := local.Open(ctx, local.Config{
		RootKey: bytes.Repeat([]byte{0x42}, local.MinRootKeyLen),
		Store:   local.NewMemKEKStore(),
	})
	if err != nil {
		t.Fatalf("key manager: %v", err)
	}
	t.Cleanup(func() { _ = km.Close() })
	return km
}

// The test issuers and tenants. The key, not the raw tenant, is what every
// address in these tests is built from.
var (
	tenantKeyT1 = tenancy.KeyFor("https://issuer.test", "t1")
	tenantKeyT2 = tenancy.KeyFor("https://issuer.test", "t2")
)

// sealedWorkspace opens a core-side sealed store over a fresh in-process
// JetStream.
func sealedWorkspace(t *testing.T, tenantKey tenancy.Key) (context.Context, jetstream.JetStream, *natsx.SealedStore, keyring.KeyManager) {
	t.Helper()
	_, js := testenv.NATS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	km := testKeys(t)
	store, err := natsx.WorkspaceBucket(ctx, js, tenantKey, km)
	if err != nil {
		t.Fatalf("workspace bucket: %v", err)
	}
	return ctx, js, store, km
}

// readSealed reads one object through the sealed store, closing the reader and
// reporting a decryption failure from either Read or Close.
func readSealed(ctx context.Context, store *natsx.SealedStore, tenant tenancy.Key, thread, name string) ([]byte, error) {
	rc, err := store.Get(ctx, tenant, thread, name)
	if err != nil {
		return nil, err
	}
	data, rerr := io.ReadAll(rc)
	cerr := rc.Close()
	if rerr != nil {
		return nil, rerr
	}
	return data, cerr
}

// TestSealedRoundTrip pins the workspace contract: what goes in comes back,
// the object is self-describing, and a second store (another process) reads it
// because the thread's wrapped DEK is recorded.
func TestSealedRoundTrip(t *testing.T) {
	t.Parallel()
	ctx, js, store, km := sealedWorkspace(t, tenantKeyT1)

	const (
		thread string = "th1"
		name   string = "artifacts/th1/r1/report.txt"
		body   string = "quarterly numbers, not for the model"
	)
	info, err := store.Put(ctx, tenantKeyT1, "th1", name, strings.NewReader(body))
	if err != nil {
		t.Fatalf("put: %v", err)
	}
	if info.Name != name {
		t.Errorf("info name = %q, want %q", info.Name, name)
	}
	if info.Size != int64(len(body)) {
		t.Errorf("info size = %d, want %d", info.Size, len(body))
	}

	got, err := readSealed(ctx, store, tenantKeyT1, thread, name)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if string(got) != body {
		t.Errorf("round trip = %q, want %q", got, body)
	}

	st, err := store.Stat(ctx, tenantKeyT1, thread, name)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if st.Size != int64(len(body)) {
		t.Errorf("stat size = %d, want %d", st.Size, len(body))
	}

	infos, err := store.List(ctx, tenantKeyT1)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	var found bool
	for _, i := range infos {
		if i.Name == name {
			found = true
		}
	}
	if !found {
		t.Errorf("list = %v, want it to contain %q", infos, name)
	}

	// Another store is another process's view: it has no cache to lean on and
	// must recover the thread DEK from the workspace itself.
	other, err := natsx.WorkspaceBucket(ctx, js, tenantKeyT1, km)
	if err != nil {
		t.Fatalf("second workspace bucket: %v", err)
	}
	got, err = readSealed(ctx, other, tenantKeyT1, thread, name)
	if err != nil {
		t.Fatalf("get through a second store: %v", err)
	}
	if string(got) != body {
		t.Errorf("second store round trip = %q, want %q", got, body)
	}

	// Every value that becomes an object key or part of the address is
	// validated before use: a thread or name that could address another
	// object, or a caller naming another tenant, is refused.
	if _, err := store.Put(ctx, tenantKeyT1, "bad.thread", "artifacts/x", strings.NewReader("x")); err == nil {
		t.Error("an invalid thread id was accepted")
	}
	if _, err := store.Put(ctx, tenantKeyT1, "th1", "../escape", strings.NewReader("x")); err == nil {
		t.Error("a traversal object name was accepted")
	}
	if _, err := store.Get(ctx, tenantKeyT1, "th1", "/absolute"); err == nil {
		t.Error("an absolute object name was accepted")
	}
	if _, err := store.Get(ctx, tenantKeyT2, "th1", name); err == nil {
		t.Error("a store opened for t1 accepted a t2 read")
	}

	// A second object of the same thread carries the same wrapped DEK, so
	// either object is enough to recover the thread's key.
	second := "outputs/s1/j1.log"
	if _, err := store.Put(ctx, tenantKeyT1, thread, second, strings.NewReader("second")); err != nil {
		t.Fatalf("put second: %v", err)
	}
	raw, err := js.ObjectStore(ctx, "ws-"+tenantKeyT1.String())
	if err != nil {
		t.Fatalf("raw store: %v", err)
	}
	first, err := raw.GetInfo(ctx, name)
	if err != nil {
		t.Fatalf("first info: %v", err)
	}
	otherObject, err := raw.GetInfo(ctx, second)
	if err != nil {
		t.Fatalf("second info: %v", err)
	}
	if first.Metadata["ar-wrapped-dek"] == "" {
		t.Error("object carries no wrapped DEK in its metadata")
	}
	if first.Metadata["ar-wrapped-dek"] != otherObject.Metadata["ar-wrapped-dek"] {
		t.Error("two objects of one thread carry different wrapped DEKs")
	}
}

// TestSealedDelete pins the cleanup contract: a stored object is gone after
// Delete, deleting a name that was never stored is not an error, and Delete
// validates its target exactly like Put.
func TestSealedDelete(t *testing.T) {
	t.Parallel()
	ctx, _, store, _ := sealedWorkspace(t, tenantKeyT1)

	const (
		thread string = "th1"
		name   string = "uploads/th1/x/a.txt"
	)
	if _, err := store.Put(ctx, tenantKeyT1, thread, name, strings.NewReader("temporary")); err != nil {
		t.Fatalf("put: %v", err)
	}
	if err := store.Delete(ctx, tenantKeyT1, thread, name); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := store.Stat(ctx, tenantKeyT1, thread, name); !errors.Is(err, jetstream.ErrObjectNotFound) {
		t.Fatalf("stat after delete = %v, want jetstream.ErrObjectNotFound", err)
	}

	if err := store.Delete(ctx, tenantKeyT1, thread, "uploads/th1/x/missing.txt"); err != nil {
		t.Fatalf("delete of a missing object = %v, want nil", err)
	}
	if err := store.Delete(ctx, tenantKeyT2, thread, name); err == nil {
		t.Fatal("delete through a store opened for t1 accepted tenant t2")
	}
	if err := store.Delete(ctx, tenantKeyT1, thread, "../escape"); err == nil {
		t.Fatal("delete accepted a traversal object name")
	}
}

// TestRelocatedObjectFailsToDecrypt is the placement binding: copying the
// ciphertext and its metadata under another name, thread or tenant must not
// yield a readable object.
func TestRelocatedObjectFailsToDecrypt(t *testing.T) {
	t.Parallel()
	ctx, js, store, km := sealedWorkspace(t, tenantKeyT1)

	const (
		thread string = "th1"
		name   string = "artifacts/th1/r1/report.txt"
		body   string = "salary band Q4"
	)
	if _, err := store.Put(ctx, tenantKeyT1, thread, name, strings.NewReader(body)); err != nil {
		t.Fatalf("put: %v", err)
	}

	raw, err := js.ObjectStore(ctx, "ws-"+tenantKeyT1.String())
	if err != nil {
		t.Fatalf("raw store: %v", err)
	}
	info, err := raw.GetInfo(ctx, name)
	if err != nil {
		t.Fatalf("info: %v", err)
	}
	ciphertext, err := raw.GetBytes(ctx, name)
	if err != nil {
		t.Fatalf("raw bytes: %v", err)
	}

	copyObject := func(t *testing.T, target jetstream.ObjectStore, key string) {
		t.Helper()
		if _, err := target.Put(ctx, jetstream.ObjectMeta{Name: key, Metadata: info.Metadata}, bytes.NewReader(ciphertext)); err != nil {
			t.Fatalf("copy under %q: %v", key, err)
		}
	}

	t.Run("another name", func(t *testing.T) {
		copyObject(t, raw, "artifacts/th1/r1/other.txt")
		got, err := readSealed(ctx, store, tenantKeyT1, thread, "artifacts/th1/r1/other.txt")
		if err == nil {
			t.Fatalf("relocated ciphertext decrypted to %q", got)
		}
	})

	t.Run("another thread", func(t *testing.T) {
		copyObject(t, raw, "artifacts/th2/r1/report.txt")
		got, err := readSealed(ctx, store, tenantKeyT1, "th2", "artifacts/th2/r1/report.txt")
		if err == nil {
			t.Fatalf("ciphertext under another thread decrypted to %q", got)
		}
	})

	t.Run("another tenant", func(t *testing.T) {
		other, err := natsx.WorkspaceBucket(ctx, js, tenantKeyT2, km)
		if err != nil {
			t.Fatalf("t2 bucket: %v", err)
		}
		rawOther, err := js.ObjectStore(ctx, "ws-"+tenantKeyT2.String())
		if err != nil {
			t.Fatalf("t2 raw store: %v", err)
		}
		copyObject(t, rawOther, name)
		got, err := readSealed(ctx, other, tenantKeyT2, thread, name)
		if err == nil {
			t.Fatalf("ciphertext under another tenant decrypted to %q", got)
		}
	})
}

// TestRawBucketIsCiphertext reads the underlying object store directly: no
// plaintext marker may survive anywhere, neither in the content nor in the
// metadata.
func TestRawBucketIsCiphertext(t *testing.T) {
	t.Parallel()
	ctx, js, store, _ := sealedWorkspace(t, tenantKeyT1)

	const (
		thread string = "th1"
		name   string = "uploads/th1/x/a.txt"
		marker string = "PLAINTEXT-MARKER-0123456789"
	)
	body := strings.Repeat(marker, 4)
	if _, err := store.Put(ctx, tenantKeyT1, thread, name, strings.NewReader(body)); err != nil {
		t.Fatalf("put: %v", err)
	}

	raw, err := js.ObjectStore(ctx, "ws-"+tenantKeyT1.String())
	if err != nil {
		t.Fatalf("raw store: %v", err)
	}
	ciphertext, err := raw.GetBytes(ctx, name)
	if err != nil {
		t.Fatalf("raw bytes: %v", err)
	}
	if bytes.Contains(ciphertext, []byte(marker)) {
		t.Fatal("the stored object contains the plaintext marker")
	}
	if bytes.Equal(ciphertext, []byte(body)) {
		t.Fatal("the stored object is the plaintext")
	}

	info, err := raw.GetInfo(ctx, name)
	if err != nil {
		t.Fatalf("info: %v", err)
	}
	for key, value := range info.Metadata {
		if strings.Contains(key+value, marker) {
			t.Errorf("metadata %q carries the plaintext marker", key)
		}
	}
}

// TestCryptoShredding proves the tenant KEK is the off switch: destroy it and
// every object of that tenant stops opening, including through a fresh store.
func TestCryptoShredding(t *testing.T) {
	t.Parallel()
	ctx, js, store, km := sealedWorkspace(t, tenantKeyT1)

	const (
		thread string = "th1"
		name   string = "artifacts/th1/r1/report.txt"
		body   string = "to be shredded"
	)
	if _, err := store.Put(ctx, tenantKeyT1, thread, name, strings.NewReader(body)); err != nil {
		t.Fatalf("put: %v", err)
	}
	if _, err := readSealed(ctx, store, tenantKeyT1, thread, name); err != nil {
		t.Fatalf("get before shredding: %v", err)
	}

	if err := km.DestroyKEK(ctx, natsx.WorkspaceKEKID(tenantKeyT1)); err != nil {
		t.Fatalf("destroy tenant KEK: %v", err)
	}

	other, err := natsx.WorkspaceBucket(ctx, js, tenantKeyT1, km)
	if err != nil {
		t.Fatalf("second workspace bucket: %v", err)
	}
	got, err := readSealed(ctx, other, tenantKeyT1, thread, name)
	if err == nil {
		t.Fatalf("object decrypted after its KEK was destroyed: %q", got)
	}
	if !errors.Is(err, keyring.ErrKEKDestroyed) {
		t.Errorf("error = %v, want keyring.ErrKEKDestroyed", err)
	}
}

// TestNodeGetsOnlyItsThreadKeys pins the delivery boundary: the runtime hands
// a node the plaintext DEK for the threads it was assigned, and no message
// carries the key of a thread assigned to another node. An accidental
// json.Marshal of a message must not render the key at all.
func TestNodeGetsOnlyItsThreadKeys(t *testing.T) {
	t.Parallel()
	ctx, _, store, _ := sealedWorkspace(t, tenantKeyT1)

	dekA, wrappedA, err := store.ThreadKey(ctx, "thA")
	if err != nil {
		t.Fatalf("thread A key: %v", err)
	}
	dekB, wrappedB, err := store.ThreadKey(ctx, "thB")
	if err != nil {
		t.Fatalf("thread B key: %v", err)
	}
	if dekA.Equal(dekB) {
		t.Fatal("two threads share one DEK")
	}

	createA := proto.CreateMsg{
		SessionID:    "sA",
		TenantKey:    tenantKeyT1,
		Thread:       "thA",
		CommandID:    "awA",
		WorkspaceKey: proto.NewThreadKey(dekA, wrappedA),
	}
	createB := proto.CreateMsg{
		SessionID:    "sB",
		TenantKey:    tenantKeyT1,
		Thread:       "thB",
		CommandID:    "awB",
		WorkspaceKey: proto.NewThreadKey(dekB, wrappedB),
	}

	bodyA, err := proto.EncodeCreateMsg(createA)
	if err != nil {
		t.Fatalf("encode create A: %v", err)
	}
	bodyB, err := proto.EncodeCreateMsg(createB)
	if err != nil {
		t.Fatalf("encode create B: %v", err)
	}
	encodedA := base64.RawURLEncoding.EncodeToString(dekA.Bytes())
	encodedB := base64.RawURLEncoding.EncodeToString(dekB.Bytes())
	if !bytes.Contains(bodyA, []byte(encodedA)) {
		t.Error("thread A's create message carries no key")
	}
	if bytes.Contains(bodyA, []byte(encodedB)) {
		t.Error("thread A's create message carries thread B's key")
	}
	if !bytes.Contains(bodyB, []byte(encodedB)) {
		t.Error("thread B's create message carries no key")
	}
	if bytes.Contains(bodyB, []byte(encodedA)) {
		t.Error("thread B's create message carries thread A's key")
	}

	// The node decodes exactly the key that was delivered for its thread.
	got, err := proto.DecodeCreateMsg(bodyA)
	if err != nil {
		t.Fatalf("decode create A: %v", err)
	}
	gotDEK, ok := got.WorkspaceKey.DEK()
	if !ok || !gotDEK.Equal(dekA) {
		t.Fatal("node did not receive thread A's key")
	}

	// A command on node A's subject for thread A carries thread A's key, and
	// no trace of thread B's.
	cmdA := proto.Command{JobID: "j1", SessionID: "sA", Thread: "thA", Op: proto.OpArchive, WorkspaceKey: proto.NewThreadKey(dekA, wrappedA)}
	cmdBody, err := proto.EncodeCommand(cmdA)
	if err != nil {
		t.Fatalf("encode command: %v", err)
	}
	if !bytes.Contains(cmdBody, []byte(encodedA)) {
		t.Error("node A's command carries no key")
	}
	if bytes.Contains(cmdBody, []byte(encodedB)) {
		t.Error("node A's command carries thread B's key")
	}

	// An ordinary marshal (a log line, an event payload) never renders the
	// key; the wire encoding is a separate, explicit path.
	safe, err := json.Marshal(createA)
	if err != nil {
		t.Fatalf("marshal create A: %v", err)
	}
	if bytes.Contains(safe, []byte(encodedA)) {
		t.Error("json.Marshal of a create message rendered the plaintext DEK")
	}
}

// TestWorkspaceTTLAtLeastMaxLifetime pins the retention floor: an archive must
// outlive the sandbox it came from, so WORKSPACE_TTL below
// SANDBOX_MAX_LIFETIME is a startup error rather than a data-loss bug.
func TestWorkspaceTTLAtLeastMaxLifetime(t *testing.T) {
	t.Run("default", func(t *testing.T) {
		t.Setenv("WORKSPACE_TTL", "")
		ttl, err := natsx.WorkspaceTTLFromEnv()
		if err != nil {
			t.Fatalf("WorkspaceTTLFromEnv: %v", err)
		}
		if ttl != natsx.DefaultWorkspaceTTL {
			t.Errorf("ttl = %v, want %v", ttl, natsx.DefaultWorkspaceTTL)
		}
		if err := natsx.CheckWorkspaceTTL(ttl, 8*time.Hour); err != nil {
			t.Errorf("default TTL rejected: %v", err)
		}
	})

	t.Run("configured", func(t *testing.T) {
		t.Setenv("WORKSPACE_TTL", "12h")
		ttl, err := natsx.WorkspaceTTLFromEnv()
		if err != nil {
			t.Fatalf("WorkspaceTTLFromEnv: %v", err)
		}
		if ttl != 12*time.Hour {
			t.Errorf("ttl = %v, want 12h", ttl)
		}
		if err := natsx.CheckWorkspaceTTL(ttl, 8*time.Hour); err != nil {
			t.Errorf("12h TTL rejected against an 8h lifetime: %v", err)
		}
	})

	t.Run("below the maximum lifetime", func(t *testing.T) {
		if err := natsx.CheckWorkspaceTTL(7*time.Hour, 8*time.Hour); err == nil {
			t.Fatal("a TTL below SANDBOX_MAX_LIFETIME was accepted")
		}
		if err := natsx.CheckWorkspaceTTL(8*time.Hour, 8*time.Hour); err != nil {
			t.Errorf("a TTL equal to SANDBOX_MAX_LIFETIME was rejected: %v", err)
		}
	})

	t.Run("malformed", func(t *testing.T) {
		t.Setenv("WORKSPACE_TTL", "a day")
		if _, err := natsx.WorkspaceTTLFromEnv(); err == nil {
			t.Fatal("a malformed WORKSPACE_TTL was accepted")
		}
	})

	t.Run("non-positive", func(t *testing.T) {
		t.Setenv("WORKSPACE_TTL", "0s")
		if _, err := natsx.WorkspaceTTLFromEnv(); err == nil {
			t.Fatal("a zero WORKSPACE_TTL was accepted")
		}
	})
}

// TestWorkspaceBucketPerIssuer pins the separation the tenant key buys: two
// issuers using the same tenant id get different buckets and different KEKs,
// and neither can list or read the other's workspace object.
func TestWorkspaceBucketPerIssuer(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	km := testKeys(t)

	keyA := tenancy.KeyFor("https://a", "t1")
	keyB := tenancy.KeyFor("https://b", "t1")
	if keyA == keyB {
		t.Fatal("two issuers with the same tenant id derived one key")
	}

	storeA, err := natsx.WorkspaceBucket(ctx, js, keyA, km)
	if err != nil {
		t.Fatalf("issuer A workspace bucket: %v", err)
	}
	storeB, err := natsx.WorkspaceBucket(ctx, js, keyB, km)
	if err != nil {
		t.Fatalf("issuer B workspace bucket: %v", err)
	}

	// The bucket names and KEK ids are derived from the keys, so they differ.
	if _, err := js.ObjectStore(ctx, "ws-"+keyA.String()); err != nil {
		t.Errorf("issuer A bucket ws-%s: %v", keyA, err)
	}
	if _, err := js.ObjectStore(ctx, "ws-"+keyB.String()); err != nil {
		t.Errorf("issuer B bucket ws-%s: %v", keyB, err)
	}
	kekA, kekB := natsx.WorkspaceKEKID(keyA), natsx.WorkspaceKEKID(keyB)
	if kekA == kekB {
		t.Errorf("two issuers share one KEK id %q", kekA)
	}
	if want := "agent-runtime-" + keyA.String(); string(kekA) != want {
		t.Errorf("issuer A KEK id = %q, want %q", kekA, want)
	}

	const (
		thread string = "th1"
		name   string = "artifacts/th1/r1/report.txt"
		body   string = "issuer A only"
	)
	if _, err := storeA.Put(ctx, keyA, thread, name, strings.NewReader(body)); err != nil {
		t.Fatalf("put through issuer A: %v", err)
	}

	infos, err := storeB.List(ctx, keyB)
	if err != nil {
		t.Fatalf("list through issuer B: %v", err)
	}
	for _, info := range infos {
		if info.Name == name {
			t.Errorf("issuer B lists issuer A's object %q", name)
		}
	}
	if got, err := readSealed(ctx, storeB, keyB, thread, name); err == nil {
		t.Fatalf("issuer B read issuer A's object: %q", got)
	}

	// A store also refuses a caller naming the other issuer's key, exactly as
	// it refuses any other tenant.
	if _, err := storeB.Get(ctx, keyA, thread, name); !errors.Is(err, natsx.ErrTenantMismatch) {
		t.Errorf("issuer B store with issuer A's key = %v, want ErrTenantMismatch", err)
	}
}
