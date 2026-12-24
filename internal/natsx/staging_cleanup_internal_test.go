package natsx

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/keyring/keymanager/local"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

type blockedFinalizeDeleteJS struct {
	jetstream.JetStream
	started chan struct{}
	unblock chan struct{}
	once    sync.Once
}

type blockedFinalizeDeleteKV struct {
	jetstream.KeyValue
	owner *blockedFinalizeDeleteJS
}

func (j *blockedFinalizeDeleteJS) KeyValue(ctx context.Context, bucket string) (jetstream.KeyValue, error) {
	kv, err := j.JetStream.KeyValue(ctx, bucket)
	if err != nil {
		return nil, err
	}
	return &blockedFinalizeDeleteKV{KeyValue: kv, owner: j}, nil
}

func (k *blockedFinalizeDeleteKV) Delete(ctx context.Context, key string, opts ...jetstream.KVDeleteOpt) error {
	if strings.HasPrefix(key, "finalize.") {
		k.owner.once.Do(func() { close(k.owner.started) })
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-k.owner.unblock:
			return errors.New("injected blocked finalize cleanup")
		}
	}
	return k.KeyValue.Delete(ctx, key, opts...)
}

func TestFinalizeStagedBlockedCleanupHonorsTimeout(t *testing.T) {
	oldTimeout := stagedCleanupTimeout
	stagedCleanupTimeout = 40 * time.Millisecond
	t.Cleanup(func() { stagedCleanupTimeout = oldTimeout })

	srv, err := server.NewServer(&server.Options{
		Host: "127.0.0.1", Port: -1, JetStream: true, StoreDir: t.TempDir(), NoLog: true, NoSigs: true,
	})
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
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := EnsureStreams(ctx, js, 1); err != nil {
		t.Fatal(err)
	}
	faults := &blockedFinalizeDeleteJS{JetStream: js, started: make(chan struct{}), unblock: make(chan struct{})}
	t.Cleanup(func() { close(faults.unblock) })
	tenant := tenancy.KeyFor("https://issuer.test", "cleanup-timeout")
	km, err := local.Open(ctx, local.Config{
		RootKey: bytes.Repeat([]byte{0x42}, local.MinRootKeyLen), Store: local.NewMemKEKStore(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = km.Close() })
	core, err := WorkspaceBucket(ctx, faults, tenant, km)
	if err != nil {
		t.Fatal(err)
	}
	dek, wrapped, err := core.ThreadKey(ctx, "th1")
	if err != nil {
		t.Fatal(err)
	}
	base, err := WorkspaceBucket(ctx, faults, tenant, nil)
	if err != nil {
		t.Fatal(err)
	}
	node, err := base.WithSessionKey("th1", "claim1", dek, wrapped)
	if err != nil {
		t.Fatal(err)
	}
	staged, err := node.Put(ctx, tenant, "th1", "outputs/blocked-cleanup", strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() { done <- core.FinalizeStaged(ctx, tenant, "th1", "claim1", staged.Staged) }()
	select {
	case <-faults.started:
	case <-time.After(time.Second):
		t.Fatal("finalize cleanup was not reached")
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("blocked cleanup unexpectedly succeeded")
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("blocked cleanup did not return within its deadline")
	}
}
