package natsx_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

const testSkillHash = "sha256:" + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// TestSkillBucketRetention (R3 Task 15) pins the shared skill store's
// retention: the bucket's TTL (the object store's stream MaxAge) outlives the
// longest run (7 days) plus the longest hold (7 days) plus the refresh age and
// clock skew, with margin.
func TestSkillBucketRetention(t *testing.T) {
	js := testenv.SkillStoreNATS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)

	if natsx.SkillStoreRetention < 14*24*time.Hour+natsx.SkillStoreRefreshAge+natsx.SkillStoreClockSkew+24*time.Hour {
		t.Fatalf("SkillStoreRetention = %s, want 14 d + refresh age + skew + at least a day", natsx.SkillStoreRetention)
	}
	if natsx.SkillStoreRefreshAge != 12*time.Hour || natsx.SkillStoreClockSkew < time.Hour {
		t.Fatalf("refresh age %s, skew %s; want 12h and at least 1h", natsx.SkillStoreRefreshAge, natsx.SkillStoreClockSkew)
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

// TestSkillStoreStale pins the refresh rule: a copy is rewritten once its age
// by the local clock, plus the skew allowance, passes the refresh age.
func TestSkillStoreStale(t *testing.T) {
	t.Parallel()
	now := time.Now()
	cases := []struct {
		age  time.Duration
		want bool
	}{
		{0, false},
		{natsx.SkillStoreRefreshAge - natsx.SkillStoreClockSkew - time.Minute, false},
		{natsx.SkillStoreRefreshAge - natsx.SkillStoreClockSkew + time.Minute, true},
		{natsx.SkillStoreRefreshAge, true},
	}
	for _, tc := range cases {
		if got := natsx.SkillStoreStale(now.Add(-tc.age), now); got != tc.want {
			t.Errorf("SkillStoreStale(age %s) = %v, want %v", tc.age, got, tc.want)
		}
	}
}

// TestSkillStoreScopeIsNoThreadID (Kin review M3): the skill store's DEK scope
// and address component can never equal a workspace thread id.
func TestSkillStoreScopeIsNoThreadID(t *testing.T) {
	t.Parallel()
	if natsx.ValidID(natsx.SkillStoreScope) {
		t.Fatalf("ValidID(%q) = true; a thread could share the skill store's DEK scope", natsx.SkillStoreScope)
	}
}

// TestSkillBucketRefusals proves the store is addressed only by a valid
// tenant key and never opened without a key manager: a skill store that
// cannot encrypt is not a state this package offers.
func TestSkillBucketRefusals(t *testing.T) {
	js := testenv.SkillStoreNATS(t)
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
	store, err := natsx.SkillBucket(ctx, js, tenantKeyT1, testKeys(t))
	if err != nil {
		t.Fatalf("SkillBucket: %v", err)
	}
	for _, bad := range []string{"", "sha256:abc", "sha256:" + strings.Repeat("G", 64), "../" + testSkillHash} {
		if err := store.Put(ctx, tenantKeyT1, bad, []byte("x"), 1); !errors.Is(err, natsx.ErrInvalidSkillHash) {
			t.Errorf("Put(hash %q) = %v, want ErrInvalidSkillHash", bad, err)
		}
	}
}

// TestSkillBucketCiphertextAndIsolation proves a stored bundle is sealed under
// the tenant's KEK in one write: the raw object is not the plaintext, its
// metadata holds only the wrapped DEK and the size, and another tenant's store
// neither opens it nor accepts the other tenant's key.
func TestSkillBucketCiphertextAndIsolation(t *testing.T) {
	js := testenv.SkillStoreNATS(t)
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
	const marker = "PLAINTEXT-SKILL-MARKER"
	body := []byte(strings.Repeat(marker, 8))
	if err := storeA.Put(ctx, tenantKeyT1, testSkillHash, body, int64(len(body))); err != nil {
		t.Fatalf("put: %v", err)
	}
	name, _ := natsx.SkillObjectName(testSkillHash)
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
	info, err := raw.GetInfo(ctx, name)
	if err != nil {
		t.Fatalf("info: %v", err)
	}
	for key := range info.Metadata {
		if key != "ar-wrapped-dek" && key != "ar-plaintext-bytes" && key != "ar-bundle-bytes" {
			t.Errorf("unexpected metadata key %q", key)
		}
	}
	got, _, err := storeA.Get(ctx, tenantKeyT1, testSkillHash, 1<<20)
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("read back = %q, %v", got, err)
	}

	if _, err := storeB.Stat(ctx, tenantKeyT2, testSkillHash); !errors.Is(err, jetstream.ErrObjectNotFound) {
		t.Errorf("tenant B's store has tenant A's object: %v", err)
	}
	if _, _, err := storeB.Get(ctx, tenantKeyT1, testSkillHash, 1<<20); !errors.Is(err, natsx.ErrTenantMismatch) {
		t.Errorf("tenant B store addressed with A's key = %v, want ErrTenantMismatch", err)
	}
	// A's sealed object copied with its metadata into B's bucket does not open.
	rawB, err := js.ObjectStore(ctx, natsx.SkillBucketName(tenantKeyT2))
	if err != nil {
		t.Fatalf("raw B: %v", err)
	}
	if _, err := rawB.Put(ctx, jetstream.ObjectMeta{Name: name, Metadata: info.Metadata}, bytes.NewReader(ciphertext)); err != nil {
		t.Fatalf("copy: %v", err)
	}
	if _, _, err := storeB.Get(ctx, tenantKeyT2, testSkillHash, 1<<20); !errors.Is(err, natsx.ErrWorkspaceKeyMismatch) {
		t.Errorf("relocated object = %v, want ErrWorkspaceKeyMismatch", err)
	}
}

// TestSkillStoreConcurrentWriters (Kin review I3): two nodes writing the same
// hash at once leave an object both can read. Each write is one Put carrying
// its own wrapped DEK, so no interleaving can pair data with another write's
// key. Since the verified writer commits its meta under a compare-and-set,
// a concurrent write may also lose cleanly to the winner with
// natsx.ErrPutConflict — the loser's copy is refused, not interleaved — so
// the invariant under test is: no other error, at least one committed
// writer, and a whole, self-consistent object either node can read.
func TestSkillStoreConcurrentWriters(t *testing.T) {
	js := testenv.SkillStoreNATS(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	t.Cleanup(cancel)
	km := testKeys(t)
	nodeA, err := natsx.SkillBucket(ctx, js, tenantKeyT1, km)
	if err != nil {
		t.Fatalf("node A: %v", err)
	}
	nodeB, err := natsx.SkillBucket(ctx, js, tenantKeyT1, km)
	if err != nil {
		t.Fatalf("node B: %v", err)
	}
	body := bytes.Repeat([]byte("bundle"), 50_000)
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := range 16 {
		node := nodeA
		if i%2 == 1 {
			node = nodeB
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- node.Put(ctx, tenantKeyT1, testSkillHash, body, int64(len(body)))
		}()
	}
	wg.Wait()
	close(errs)
	committed := 0
	for err := range errs {
		switch {
		case err == nil:
			committed++
		case errors.Is(err, natsx.ErrPutConflict):
			// A concurrent writer committed its own version first; the
			// loser's write was refused without touching the winner.
		default:
			t.Fatalf("concurrent put: %v", err)
		}
	}
	if committed == 0 {
		t.Fatal("no concurrent put committed a bundle")
	}
	for name, node := range map[string]*natsx.SkillStore{"A": nodeA, "B": nodeB} {
		got, _, err := node.Get(ctx, tenantKeyT1, testSkillHash, 1<<22)
		if err != nil || !bytes.Equal(got, body) {
			t.Errorf("node %s read after concurrent writes: %d bytes, %v", name, len(got), err)
		}
	}
}

// TestSkillStoreRecordsSizes (Kin review A): Stat reports the stored copy's
// sealed plaintext size and the bundle's uncompressed size, which a loader
// weighs its memory reservation by before reading anything.
func TestSkillStoreRecordsSizes(t *testing.T) {
	js := testenv.SkillStoreNATS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	store, err := natsx.SkillBucket(ctx, js, tenantKeyT1, testKeys(t))
	if err != nil {
		t.Fatalf("SkillBucket: %v", err)
	}
	body := bytes.Repeat([]byte("z"), 1000)
	if err := store.Put(ctx, tenantKeyT1, testSkillHash, body, 4096); err != nil {
		t.Fatalf("put: %v", err)
	}
	info, err := store.Stat(ctx, tenantKeyT1, testSkillHash)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if info.PlaintextBytes != 1000 || info.BundleBytes != 4096 {
		t.Errorf("sizes = %d plaintext, %d bundle; want 1000 and 4096", info.PlaintextBytes, info.BundleBytes)
	}
}

// TestSkillStorePurgeVersion (Kin review, I2 window): evicting purges only the
// chunks of the version that was read. A newer version written meanwhile
// keeps its chunks and stays readable; purging the current version makes it
// unreadable.
func TestSkillStorePurgeVersion(t *testing.T) {
	js := testenv.SkillStoreNATS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	store, err := natsx.SkillBucket(ctx, js, tenantKeyT1, testKeys(t))
	if err != nil {
		t.Fatalf("SkillBucket: %v", err)
	}
	if err := store.Put(ctx, tenantKeyT1, testSkillHash, []byte("old"), 3); err != nil {
		t.Fatalf("put old: %v", err)
	}
	old, err := store.Stat(ctx, tenantKeyT1, testSkillHash)
	if err != nil {
		t.Fatalf("stat old: %v", err)
	}
	if err := store.Put(ctx, tenantKeyT1, testSkillHash, []byte("new"), 3); err != nil {
		t.Fatalf("put new: %v", err)
	}
	if err := store.PurgeVersion(ctx, tenantKeyT1, testSkillHash, old.NUID); err != nil {
		t.Fatalf("purge old version: %v", err)
	}
	got, current, err := store.Get(ctx, tenantKeyT1, testSkillHash, 1<<20)
	if err != nil || string(got) != "new" {
		t.Fatalf("newer version after purging the old one = %q, %v", got, err)
	}
	if err := store.PurgeVersion(ctx, tenantKeyT1, testSkillHash, current.NUID); err != nil {
		t.Fatalf("purge current version: %v", err)
	}
	if got, _, err := store.Get(ctx, tenantKeyT1, testSkillHash, 1<<20); err == nil {
		t.Fatalf("purged version still reads: %q", got)
	}
	if err := store.PurgeVersion(ctx, tenantKeyT1, testSkillHash, "bad.nuid>"); err == nil {
		t.Error("PurgeVersion accepted a NUID that is not a subject token")
	}
}
