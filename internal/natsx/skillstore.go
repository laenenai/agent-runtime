package natsx

import (
	"context"
	"fmt"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/keyring"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// The shared skill store holds a tenant's verified skill bundles, keyed by
// bundle hash, so a run's skills reload on any node: a replay on another node,
// or after the node's local cache evicted the bundle, reads the store instead
// of a signed URL that may have expired or a source that may have changed.
//
// It is the workspace's sealed store over another bucket. Every object is
// sealed with a DEK under the tenant's KEK (WorkspaceKEKID), the same envelope
// as the workspace; NATS never holds a plaintext bundle. The DEK scope is the
// fixed SkillStoreScope in place of a thread. The skills package re-verifies
// each bundle's hash on every read, so a relocated object can at worst be
// refused, never accepted as another version.
//
// R5's tenant shred must purge skills-<tenant key> alongside ws-<tenant key>.

const skillBucketPrefix = "skills-"

// SkillStoreScope is the DEK scope of the skill store: the "thread" argument
// of the sealed store's methods and the key id of its wrapped DEKs.
const SkillStoreScope = "skills"

// SkillStoreRetention is the skill bucket's TTL, which JetStream applies as
// the object store stream's MaxAge: an object expires that long after it was
// last written. It covers the longest run (max_run_seconds, 7 days) plus the
// longest approval hold (7 days) plus two days of margin. The skills package
// rewrites an object that a load finds older than the margin, so the bound is
// measured from a run's latest load rather than the bundle's first upload.
const SkillStoreRetention = 16 * 24 * time.Hour

// SkillStoreRefreshAge is how old a stored bundle may be before a load writes
// it again: the retention minus the longest run and hold, so a run that loads
// a bundle finds it stored for its whole life.
const SkillStoreRefreshAge = SkillStoreRetention - 14*24*time.Hour

// SkillBucketName returns the tenant's skill bucket name, "skills-<tenant
// key>", or "" for a zero key, which no tenant owns.
func SkillBucketName(k tenancy.Key) string {
	if k.IsZero() {
		return ""
	}
	return skillBucketPrefix + k.String()
}

// SkillBucket returns the tenant's shared skill store, creating it on first
// use with SkillStoreRetention as its TTL. The tenant key must come from the
// verified run, never from a request value: it is the only thing that selects
// the bucket and the KEK.
//
// km is required. A store that could not seal its objects would hold plaintext
// bundles in NATS, so without a key manager the caller has no store at all.
func SkillBucket(ctx context.Context, js jetstream.JetStream, k tenancy.Key, km keyring.KeyManager) (*SealedStore, error) {
	if k.IsZero() || !ValidID(k.String()) {
		return nil, fmt.Errorf("natsx: skill bucket: tenant key: %w", ErrInvalidID)
	}
	if km == nil {
		return nil, ErrKeyManagerRequired
	}
	name := SkillBucketName(k)
	store, err := js.CreateOrUpdateObjectStore(ctx, jetstream.ObjectStoreConfig{
		Bucket:  name,
		TTL:     SkillStoreRetention,
		Storage: jetstream.FileStorage,
	})
	if err != nil {
		return nil, fmt.Errorf("natsx: open bucket %s: %w", name, err)
	}
	return &SealedStore{store: store, tenant: k, km: km, keys: make(map[string]threadKey)}, nil
}
