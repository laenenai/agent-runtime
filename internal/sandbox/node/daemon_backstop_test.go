package node

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/keyring"
	"github.com/laenenai/agent-runtime/internal/keyring/keymanager/local"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// TestSandboxdBackstopExpires proves the node's own reaper is a real backstop:
// with no Restate timer running, an idle sandbox is archived, destroyed and
// reported as expired.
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
	d := New(Config{NodeID: "n1", Capacity: 2}, nc, js, NewLocalManager(base))
	go func() { _ = d.Run(ctx) }()
	t.Cleanup(cancel)

	cm := proto.CreateMsg{
		SessionID:    "s1",
		TenantKey:    internalTenantKey,
		Thread:       "th1",
		AwakeableID:  "aw1",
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
			assertArchived(t, js, internalTenantKey, "th1")
			if _, err := os.Stat(filepath.Join(base, "s1")); !os.IsNotExist(err) {
				t.Fatalf("sandbox workspace still exists after expiry (err %v)", err)
			}
			return
		case <-deadline:
			t.Fatal("no expired result after the idle timeout and grace")
		}
	}
}

// assertArchived checks that the thread's archive object exists.
func assertArchived(t *testing.T, js jetstream.JetStream, tenantKey tenancy.Key, thread string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	store, err := natsx.WorkspaceBucket(ctx, js, tenantKey, nodeTestKeys(t))
	if err != nil {
		t.Fatalf("workspace bucket: %v", err)
	}
	if _, err := store.Stat(ctx, tenantKey, thread, "threads/"+thread+"/workspace.tar.gz"); err != nil {
		t.Fatalf("archive object %s: %v", "threads/"+thread+"/workspace.tar.gz", err)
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
