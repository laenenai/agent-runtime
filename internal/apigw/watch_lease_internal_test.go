package apigw

import (
	"context"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// TestWatchLeaseHeartbeatRefreshes proves an open lease survives longer than its
// TTL because the heartbeat renews it. Without the heartbeat, the key expires
// and the lease is lost.
func TestWatchLeaseHeartbeatRefreshes(t *testing.T) {
	_, js := testenv.NATS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	const ttl = 2 * time.Second
	if _, err := js.UpdateKeyValue(ctx, jetstream.KeyValueConfig{
		Bucket:   natsx.KVWatchLeases,
		TTL:      ttl,
		History:  1,
		Storage:  jetstream.FileStorage,
		Replicas: 1,
	}); err != nil {
		t.Fatalf("shorten watch lease TTL: %v", err)
	}
	tk := tenancy.KeyFor("https://watch.example", "t1")
	lease, err := acquireWatchLease(ctx, js, tk, "r1")
	if err != nil {
		t.Fatalf("acquireWatchLease: %v", err)
	}
	defer lease.Close(ctx)

	time.Sleep(ttl + time.Second)
	select {
	case <-lease.Lost():
		t.Fatal("lease lost while its heartbeat was refreshing it")
	default:
	}
	kv, err := js.KeyValue(ctx, natsx.KVWatchLeases)
	if err != nil {
		t.Fatalf("watch lease bucket: %v", err)
	}
	key, err := watchLeaseKey(tk, "r1")
	if err != nil {
		t.Fatalf("watchLeaseKey: %v", err)
	}
	if _, err := kv.Get(ctx, key); err != nil {
		t.Fatalf("lease after resume past TTL: %v", err)
	}
}
