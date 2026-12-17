package authn

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/natsx"
)

// ReplayBucket is the NATS KV bucket every gateway replica shares to remember
// run token identifiers. Each entry expires with its token, so the bucket holds
// only tokens that could still be presented.
const ReplayBucket = "token_jti"

// minReplayTTL is the shortest lifetime a KV entry is written with. The server
// rejects a non-positive TTL, and a token at the very end of its life still
// has to be recorded for the moment it could be replayed.
const minReplayTTL = time.Second

// NATSReplayCache is the ReplayCache every API gateway replica shares. It is
// the reason a token used at one replica is refused at another: the bucket is
// one store, not a per-process memory.
//
// The bucket has no bucket-wide TTL. Each entry carries its own, equal to the
// token's remaining lifetime, which is what keeps the bucket bounded without
// shortening or lengthening any token's protection.
type NATSReplayCache struct {
	kv jetstream.KeyValue
}

// NewNATSReplayCache opens or creates the shared replay bucket. replicas is the
// stream replication factor; 1 in tests and development.
func NewNATSReplayCache(ctx context.Context, js jetstream.JetStream, replicas int) (*NATSReplayCache, error) {
	if replicas < 1 {
		replicas = 1
	}
	kv, err := js.CreateOrUpdateKeyValue(ctx, jetstream.KeyValueConfig{
		Bucket:  ReplayBucket,
		History: 1,
		Storage: jetstream.FileStorage,
		// Per-key TTL is only enabled on the underlying stream when the bucket
		// sets a limit-marker TTL; without it the server refuses a per-message
		// TTL and every accepted token would look unrecordable. A marker only
		// tells a watcher that a key expired, so it may live briefly.
		LimitMarkerTTL: time.Minute,
		Replicas:       replicas,
	})
	if err != nil {
		return nil, fmt.Errorf("authn: ensure kv %s: %w", ReplayBucket, err)
	}
	return &NATSReplayCache{kv: kv}, nil
}

// Seen records a replay key and reports whether it was already there. The
// write is a create, not a put, so two replicas racing on the same token cannot
// both see "not seen": exactly one create succeeds and the other reads
// ErrKeyExists.
func (c *NATSReplayCache) Seen(ctx context.Context, key string, until time.Time) (bool, error) {
	if !validReplayKey(key) {
		// The key becomes a KV key. Verify already refuses a token whose jti
		// is not an identifier; this keeps any other caller from writing an
		// arbitrary one.
		return false, fmt.Errorf("authn: replay key: %w", natsx.ErrInvalidID)
	}
	ttl := time.Until(until)
	if ttl < minReplayTTL {
		ttl = minReplayTTL
	}
	_, err := c.kv.Create(ctx, key, []byte("1"), jetstream.KeyTTL(ttl))
	if err == nil {
		return false, nil
	}
	if errors.Is(err, jetstream.ErrKeyExists) {
		return true, nil
	}
	return false, fmt.Errorf("authn: record replay key: %w", err)
}

// MemoryReplayCache is an in-process ReplayCache. It is for a single process's
// tests and for nothing else: two replicas with separate memories would both
// accept the same token.
type MemoryReplayCache struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

// NewMemoryReplayCache returns an empty in-process cache.
func NewMemoryReplayCache() *MemoryReplayCache {
	return &MemoryReplayCache{seen: make(map[string]time.Time)}
}

// Seen records key until the given time and reports whether it was live when
// asked.
func (c *MemoryReplayCache) Seen(_ context.Context, key string, until time.Time) (bool, error) {
	if !validReplayKey(key) {
		return false, fmt.Errorf("authn: replay key: %w", natsx.ErrInvalidID)
	}
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	for seen, expiry := range c.seen {
		if !now.Before(expiry) {
			delete(c.seen, seen)
		}
	}
	if expiry, ok := c.seen[key]; ok && now.Before(expiry) {
		return true, nil
	}
	c.seen[key] = until
	return false, nil
}

// validReplayKey accepts a plain identifier (the historical per-process test
// and direct use) or the verifier's per-issuer "app-<sha256 hex>" key. Both are
// safe KV keys; anything else is refused before it is written.
func validReplayKey(key string) bool {
	if natsx.ValidID(key) {
		return true
	}
	const prefix = "app-"
	if !strings.HasPrefix(key, prefix) || len(key) != len(prefix)+64 {
		return false
	}
	for _, c := range key[len(prefix):] {
		if c < '0' || c > '9' {
			if c < 'a' || c > 'f' {
				return false
			}
		}
	}
	return true
}
