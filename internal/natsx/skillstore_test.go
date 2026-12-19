package natsx_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// TestSkillBucketRetention (R3 Task 15) pins the shared skill store's
// retention: the bucket's TTL (the object store's stream MaxAge) outlives the
// longest run (7 days) plus the longest hold (7 days) plus margin, so a replay
// anywhere in a run's life finds its approved bundles.
func TestSkillBucketRetention(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)

	if natsx.SkillStoreRetention < 15*24*time.Hour {
		t.Fatalf("SkillStoreRetention = %s, want at least 15 days", natsx.SkillStoreRetention)
	}
	if _, err := natsx.SkillBucket(ctx, js, tenantKeyT1, testKeys(t)); err != nil {
		t.Fatalf("SkillBucket: %v", err)
	}
	name := "skills-" + tenantKeyT1.String()
	if got := natsx.SkillBucketName(tenantKeyT1); got != name {
		t.Fatalf("SkillBucketName = %q, want %q", got, name)
	}
	raw, err := js.ObjectStore(ctx, name)
	if err != nil {
		t.Fatalf("open %s: %v", name, err)
	}
	status, err := raw.Status(ctx)
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if status.TTL() != natsx.SkillStoreRetention {
		t.Errorf("bucket TTL = %s, want %s", status.TTL(), natsx.SkillStoreRetention)
	}
	stream, err := js.Stream(ctx, "OBJ_"+name)
	if err != nil {
		t.Fatalf("stream: %v", err)
	}
	if got := stream.CachedInfo().Config.MaxAge; got != natsx.SkillStoreRetention {
		t.Errorf("stream MaxAge = %s, want %s", got, natsx.SkillStoreRetention)
	}
}

// TestSkillBucketRefusals proves the store is addressed only by a valid
// tenant key and never opened without a key manager: a skill store that
// cannot encrypt is not a state this package offers.
func TestSkillBucketRefusals(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)

	if _, err := natsx.SkillBucket(ctx, js, tenancy.Key{}, testKeys(t)); !errors.Is(err, natsx.ErrInvalidID) {
		t.Errorf("zero tenant key = %v, want ErrInvalidID", err)
	}
	if _, err := natsx.SkillBucket(ctx, js, tenantKeyT1, nil); !errors.Is(err, natsx.ErrKeyManagerRequired) {
		t.Errorf("nil key manager = %v, want ErrKeyManagerRequired", err)
	}
	if got := natsx.SkillBucketName(tenancy.Key{}); got != "" {
		t.Errorf("SkillBucketName(zero) = %q, want empty", got)
	}
}

// TestSkillBucketCiphertextAndIsolation proves a stored bundle is sealed under
// the tenant's KEK (the raw object is not the plaintext) and that another
// tenant's store neither lists nor opens it.
func TestSkillBucketCiphertextAndIsolation(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	km := testKeys(t)

	storeA, err := natsx.SkillBucket(ctx, js, tenantKeyT1, km)
	if err != nil {
		t.Fatalf("SkillBucket A: %v", err)
	}
	storeB, err := natsx.SkillBucket(ctx, js, tenantKeyT2, km)
	if err != nil {
		t.Fatalf("SkillBucket B: %v", err)
	}
	const (
		name   = "sha256/0123"
		marker = "PLAINTEXT-SKILL-MARKER"
	)
	body := strings.Repeat(marker, 8)
	if _, err := storeA.Put(ctx, tenantKeyT1, natsx.SkillStoreScope, name, strings.NewReader(body)); err != nil {
		t.Fatalf("put: %v", err)
	}
	raw, err := js.ObjectStore(ctx, natsx.SkillBucketName(tenantKeyT1))
	if err != nil {
		t.Fatalf("raw store: %v", err)
	}
	ciphertext, err := raw.GetBytes(ctx, name)
	if err != nil {
		t.Fatalf("raw bytes: %v", err)
	}
	if bytes.Contains(ciphertext, []byte(marker)) {
		t.Fatal("the stored skill object contains the plaintext")
	}
	got, err := readSealed(ctx, storeA, tenantKeyT1, natsx.SkillStoreScope, name)
	if err != nil || string(got) != body {
		t.Fatalf("read back = %q, %v", got, err)
	}

	if _, err := storeB.Get(ctx, tenantKeyT2, natsx.SkillStoreScope, name); err == nil {
		t.Fatal("tenant B opened tenant A's skill object")
	}
	if _, err := storeB.Get(ctx, tenantKeyT1, natsx.SkillStoreScope, name); !errors.Is(err, natsx.ErrTenantMismatch) {
		t.Errorf("tenant B store addressed with A's key = %v, want ErrTenantMismatch", err)
	}
}
