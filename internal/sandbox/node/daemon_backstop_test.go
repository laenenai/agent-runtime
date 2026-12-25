package node

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/keyring"
	"github.com/laenenai/agent-runtime/internal/keyring/keymanager/local"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/sandbox/envd"
	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// TestSandboxdBackstopExpires proves the node's own reaper is a real backstop:
// with no Restate timer running, an idle sandbox is archived, destroyed and
// reported as expired. The archive is fenced by the claim (R3 Task 16c,
// M-b): it goes to the claim's backstop key, and the thread's workspace
// archive, which a newer sandbox may have written, is left as it was.
func TestSandboxdBackstopExpires(t *testing.T) {
	oldGrace, oldInterval := backstopGrace, reapInterval
	backstopGrace = time.Second
	reapInterval = 200 * time.Millisecond
	t.Cleanup(func() {
		backstopGrace, reapInterval = oldGrace, oldInterval
	})

	nc, js := testenv.NATS(t)
	base := t.TempDir()

	results := make(chan proto.Result, 8)
	sub, err := nc.Subscribe(proto.SubjResult("n1", "s1"), func(m *nats.Msg) {
		var r proto.Result
		if json.Unmarshal(m.Data, &r) == nil {
			results <- r
		}
	})
	if err != nil {
		t.Fatalf("subscribe results: %v", err)
	}
	t.Cleanup(func() { _ = sub.Unsubscribe() })
	if err := nc.Flush(); err != nil {
		t.Fatalf("flush: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// A newer workspace archive the orphan must not overwrite.
	putWorkspaceObject(t, js, "threads/th1/workspace.tar.gz", "newer")
	d := New(Config{NodeID: "n1", Capacity: 2}, nc, js, NewLocalManager(base))
	go func() { _ = d.Run(ctx) }()
	t.Cleanup(cancel)

	cm := proto.CreateMsg{
		SessionID:    "s1",
		TenantKey:    internalTenantKey,
		Thread:       "th1",
		V:            proto.ProtocolVersion,
		CommandID:    "aw1",
		IdleTimeout:  time.Second,
		MaxLifetime:  time.Hour,
		WorkspaceKey: nodeThreadKey(t, js, internalTenantKey, "th1"),
	}
	b, err := proto.EncodeCreateMsg(cm)
	if err != nil {
		t.Fatalf("encode create: %v", err)
	}
	pctx, pcancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer pcancel()
	if _, err := js.Publish(pctx, proto.SubjCreate, b, jetstream.WithMsgID(cm.SessionID)); err != nil {
		t.Fatalf("publish create: %v", err)
	}

	deadline := time.After(10 * time.Second)
	for {
		select {
		case r := <-results:
			if r.Kind != proto.ResultExpired {
				continue
			}
			if r.NodeID != "n1" || r.SessionID != "s1" {
				t.Fatalf("expired result = %+v, want node n1 session s1", r)
			}
			// R3 Task 16c (M2): the expiry names the claim that created
			// the sandbox, and the protocol version.
			if r.CommandID != "aw1" || r.V != proto.ProtocolVersion {
				t.Fatalf("expired result names claim %q, version %d; want aw1, %d", r.CommandID, r.V, proto.ProtocolVersion)
			}
			fenced := proto.BackstopArchiveKey("th1", "aw1")
			if r.ArchiveKey != fenced {
				t.Fatalf("expired result names archive %q, want the claim-fenced %q", r.ArchiveKey, fenced)
			}
			finalizeStagedResult(t, js, internalTenantKey, "th1", r.CommandID, r.Staged)
			// The runtime's half of the expiry now also confirms the
			// finalized archive on the archived subject; until then the
			// node holds the VM alive.
			confirmArchiveFinalized(t, nc, r.CommandID)
			assertArchived(t, js, internalTenantKey, "th1", fenced)
			if got := readWorkspaceObject(t, js, "threads/th1/workspace.tar.gz"); got != "newer" {
				t.Fatalf("the backstop overwrote the thread's workspace archive (%d bytes)", len(got))
			}
			waitWorkspaceGone(t, filepath.Join(base, "s1"))
			return
		case <-deadline:
			t.Fatal("no expired result after the idle timeout and grace")
		}
	}
}

type archiveTestVM struct{ client *envd.Client }

func (v archiveTestVM) Envd() *envd.Client          { return v.client }
func (archiveTestVM) Destroy(context.Context) error { return nil }

// TestBackstopArchiveUsesOneClaimSnapshot forces claim redelivery after expiry
// has begun but before the archive read resumes. The archive must use the same
// claim as the expiry result, or the runtime correctly refuses its staging
// generation and the backstop is unusable.
func TestBackstopArchiveUsesOneClaimSnapshot(t *testing.T) {
	// This test does not play the runtime's confirmation, so shorten the
	// wait: the expiry's result is published before the wait begins, and
	// the unconfirmed window passes quickly instead of blocking for the
	// production bound.
	oldWindow := backstopConfirmWindow
	backstopConfirmWindow = 250 * time.Millisecond
	t.Cleanup(func() { backstopConfirmWindow = oldWindow })
	entered := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/archive" {
			http.NotFound(w, r)
			return
		}
		close(entered)
		<-release
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("archive-bytes"))
	}))
	t.Cleanup(srv.Close)
	client := envd.NewClient(func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
	})

	nc, js := testenv.NATS(t)
	core, err := natsx.WorkspaceBucket(context.Background(), js, internalTenantKey, nodeTestKeys(t))
	if err != nil {
		t.Fatal(err)
	}
	dek, wrapped, err := core.ThreadKey(context.Background(), "th1")
	if err != nil {
		t.Fatal(err)
	}
	s := &session{
		id: "s1", tenant: internalTenantKey, thread: "th1", claimID: "claim-old",
		dek: dek, wrapped: wrapped, vm: archiveTestVM{client: client},
		ctx: context.Background(), running: make(map[string]bool), results: make(map[string]proto.Result),
	}
	d := &Daemon{
		nc: nc, js: js, cfg: Config{NodeID: "n1", Capacity: 1},
		log: slog.New(slog.NewTextHandler(io.Discard, nil)), free: make(chan struct{}, 1),
	}
	results := make(chan proto.Result, 1)
	sub, err := nc.Subscribe(proto.SubjResult("n1", "s1"), func(msg *nats.Msg) {
		var result proto.Result
		if json.Unmarshal(msg.Data, &result) == nil {
			results <- result
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sub.Unsubscribe() })
	if err := nc.Flush(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		d.expireSession(context.Background(), s)
	}()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("expiry did not reach the archive")
	}
	s.mu.Lock()
	s.claimID = "claim-new"
	s.mu.Unlock()
	unblock()

	var result proto.Result
	select {
	case result = <-results:
	case <-time.After(30 * time.Second):
		t.Fatal("expiry did not publish its archive")
	}
	<-done
	if result.CommandID != "claim-old" {
		t.Fatalf("expiry claim = %q, want claim-old", result.CommandID)
	}
	finalizeStagedResult(t, js, internalTenantKey, "th1", result.CommandID, result.Staged)
	assertArchived(t, js, internalTenantKey, "th1", result.ArchiveKey)
}

// confirmArchiveFinalized plays the runtime's archive confirmation:
// SandboxSession/MarkExpired publishes it after the staged archive is
// durably finalized, which releases the node to destroy the sandbox's VM.
func confirmArchiveFinalized(t *testing.T, nc *nats.Conn, claim string) {
	t.Helper()
	if err := nc.Publish(proto.SubjArchived("n1", "s1"), []byte(claim)); err != nil {
		t.Fatalf("confirm the finalized archive: %v", err)
	}
	if err := nc.Flush(); err != nil {
		t.Fatalf("flush the archive confirmation: %v", err)
	}
}

// waitWorkspaceGone waits for the destroyed sandbox's workspace directory to
// disappear.
func waitWorkspaceGone(t *testing.T, dir string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(dir); os.IsNotExist(err) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("sandbox workspace %s still exists after the confirmed expiry", dir)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// putWorkspaceObject writes one object to the test tenant's workspace bucket.
func putWorkspaceObject(t *testing.T, js jetstream.JetStream, key, data string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	store, err := natsx.WorkspaceBucket(ctx, js, internalTenantKey, nodeTestKeys(t))
	if err != nil {
		t.Fatalf("workspace bucket: %v", err)
	}
	if _, err := store.Put(ctx, internalTenantKey, "th1", key, strings.NewReader(data)); err != nil {
		t.Fatalf("put %s: %v", key, err)
	}
}

// readWorkspaceObject reads one object of the test tenant's workspace bucket.
func readWorkspaceObject(t *testing.T, js jetstream.JetStream, key string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	store, err := natsx.WorkspaceBucket(ctx, js, internalTenantKey, nodeTestKeys(t))
	if err != nil {
		t.Fatalf("workspace bucket: %v", err)
	}
	rc, err := store.Get(ctx, internalTenantKey, "th1", key)
	if err != nil {
		t.Fatalf("get %s: %v", key, err)
	}
	defer func() { _ = rc.Close() }()
	b, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("read %s: %v", key, err)
	}
	return string(b)
}

// finalizeStagedResult performs the runtime half of a node result in this
// daemon-only test, which intentionally runs without SandboxGate.
func finalizeStagedResult(t *testing.T, js jetstream.JetStream, tenantKey tenancy.Key, thread, generation string, staged *natsx.StagedObject) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	store, err := natsx.WorkspaceBucket(ctx, js, tenantKey, nodeTestKeys(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.FinalizeStaged(ctx, tenantKey, thread, generation, staged); err != nil {
		t.Fatalf("finalize staged result: %v", err)
	}
}

// assertArchived checks that an archive object exists.
func assertArchived(t *testing.T, js jetstream.JetStream, tenantKey tenancy.Key, thread, key string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	store, err := natsx.WorkspaceBucket(ctx, js, tenantKey, nodeTestKeys(t))
	if err != nil {
		t.Fatalf("workspace bucket: %v", err)
	}
	if _, err := store.Stat(ctx, tenantKey, thread, key); err != nil {
		t.Fatalf("archive object %s: %v", key, err)
	}
}

// internalTenantKey is the tenant key the in-package node tests address.
var internalTenantKey = tenancy.KeyFor("https://issuer.test", "t1")

// nodeTestKeys is this package's in-memory key manager, shared by the message
// it builds and the assertion it makes.
var (
	nodeTestKeysOnce sync.Once
	nodeTestKeysKM   keyring.KeyManager
	nodeTestKeysErr  error
)

func nodeTestKeys(t *testing.T) keyring.KeyManager {
	t.Helper()
	nodeTestKeysOnce.Do(func() {
		nodeTestKeysKM, nodeTestKeysErr = local.Open(context.Background(), local.Config{
			RootKey: []byte("backstop-workspace-root-key-000001"),
			Store:   local.NewMemKEKStore(),
		})
	})
	if nodeTestKeysErr != nil {
		t.Fatalf("workspace keys: %v", nodeTestKeysErr)
	}
	return nodeTestKeysKM
}

// nodeThreadKey is the runtime side of a CreateMsg.
func nodeThreadKey(t *testing.T, js jetstream.JetStream, tenantKey tenancy.Key, thread string) *proto.ThreadKey {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	store, err := natsx.WorkspaceBucket(ctx, js, tenantKey, nodeTestKeys(t))
	if err != nil {
		t.Fatalf("workspace bucket: %v", err)
	}
	dek, wrapped, err := store.ThreadKey(ctx, thread)
	if err != nil {
		t.Fatalf("thread key: %v", err)
	}
	return proto.NewThreadKey(dek, wrapped)
}
