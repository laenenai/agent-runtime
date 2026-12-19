package heldstate_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/heldstate"
	"github.com/laenenai/agent-runtime/internal/keyring"
	"github.com/laenenai/agent-runtime/internal/labels"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/runkeys"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

const (
	canaryArg = "argument-canary-7f3a9c"
	canaryMsg = "message-canary-4b2e1d"
)

type fixture struct {
	t     *testing.T
	ctx   context.Context
	js    jetstream.JetStream
	km    keyring.KeyManager
	tk    tenancy.Key
	keys  *runkeys.Keys
	store *heldstate.Store
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	_, js := testenv.NATS(t)
	return newFixtureOn(t, js, testenv.Keys(t), "iss-a", "tenant-1")
}

func newFixtureOn(t *testing.T, js jetstream.JetStream, km keyring.KeyManager, iss, rawTenant string) *fixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	tk := tenancy.KeyFor(iss, rawTenant)
	keys, err := runkeys.Open(ctx, js, km, tk)
	if err != nil {
		t.Fatalf("open runkeys: %v", err)
	}
	store, err := heldstate.Open(ctx, js, keys, tk)
	if err != nil {
		t.Fatalf("open heldstate: %v", err)
	}
	return &fixture{t: t, ctx: ctx, js: js, km: km, tk: tk, keys: keys, store: store}
}

func threadID(iss, rawThread string) string {
	return appauth.InternalThreadID(iss, rawThread)
}

func sampleState(now time.Time) heldstate.State {
	return heldstate.State{
		PrevRunID:  "run-prev",
		MJTI:       "mjti-1",
		ApprovalID: "apr-1",
		Tool:       "erp.book_invoice",
		ActionHash: "sha256:abc123",
		Arguments:  json.RawMessage(`{"note":"` + canaryArg + `"}`),
		Label:      labels.Label{Level: "confidential", Compartments: []string{"finance", "legal"}},
		Messages:   []llm.Message{{Role: "user", Content: "please " + canaryMsg}},
		Approvals:  2,
		HeldUntil:  now.Unix() + 600,
		Skill:      "invoice-intake",
		SkillHash:  "sha256:def456",
	}
}

func (f *fixture) objectStore() jetstream.ObjectStore {
	f.t.Helper()
	os, err := f.js.ObjectStore(f.ctx, "held-"+f.tk.String())
	if err != nil {
		f.t.Fatalf("open held object store: %v", err)
	}
	return os
}

func (f *fixture) claimKV() jetstream.KeyValue {
	f.t.Helper()
	kv, err := f.js.KeyValue(f.ctx, "heldclaim-"+f.tk.String())
	if err != nil {
		f.t.Fatalf("open held claim bucket: %v", err)
	}
	return kv
}

func (f *fixture) objectBytes(at, run string) []byte {
	f.t.Helper()
	raw, err := f.objectStore().GetBytes(f.ctx, at+"/"+run)
	if err != nil {
		f.t.Fatalf("read held object bytes: %v", err)
	}
	return raw
}

func requireExpired(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, heldstate.ErrExpired) {
		t.Fatalf("error = %v, want ErrExpired", err)
	}
}

func TestBucketMaxAge(t *testing.T) {
	f := newFixture(t)
	want := (604800 + 7200) * time.Second
	osStatus, err := f.objectStore().Status(f.ctx)
	if err != nil {
		t.Fatalf("object store status: %v", err)
	}
	if osStatus.TTL() != want {
		t.Fatalf("held bucket MaxAge = %s, want %s", osStatus.TTL(), want)
	}
	kvStatus, err := f.claimKV().Status(f.ctx)
	if err != nil {
		t.Fatalf("claim bucket status: %v", err)
	}
	if kvStatus.TTL() != want {
		t.Fatalf("heldclaim bucket MaxAge = %s, want %s", kvStatus.TTL(), want)
	}
}

func TestHeldRoundTrip(t *testing.T) {
	f := newFixture(t)
	now := time.Unix(1_800_000_000, 0)
	at := threadID("iss-a", "thread-a")
	run := "run-1"
	st := sampleState(now)

	if err := f.store.Put(f.ctx, at, run, st); err != nil {
		t.Fatalf("Put: %v", err)
	}
	raw := f.objectBytes(at, run)
	if bytes.Contains(raw, []byte(canaryArg)) {
		t.Fatal("stored object contains the argument canary in plaintext")
	}
	if bytes.Contains(raw, []byte(canaryMsg)) {
		t.Fatal("stored object contains the message canary in plaintext")
	}
	info, err := f.objectStore().GetInfo(f.ctx, at+"/"+run)
	if err != nil {
		t.Fatalf("GetInfo: %v", err)
	}
	for key, value := range info.Metadata {
		if bytes.Contains([]byte(value), []byte(canaryArg)) ||
			bytes.Contains([]byte(value), []byte(canaryMsg)) {
			t.Fatalf("object metadata %q contains a canary in plaintext", key)
		}
	}

	got, err := f.store.Claim(f.ctx, at, run, "cont-1", now)
	if err != nil {
		t.Fatalf("Claim: %v", err)
	}
	if !reflect.DeepEqual(got, st) {
		t.Fatalf("Claim returned %+v, want %+v", got, st)
	}
}

func TestClaimSameClaimantIdempotent(t *testing.T) {
	f := newFixture(t)
	now := time.Unix(1_800_000_000, 0)
	at := threadID("iss-a", "thread-a")
	run := "run-idempotent"
	st := sampleState(now)

	if err := f.store.Put(f.ctx, at, run, st); err != nil {
		t.Fatalf("Put: %v", err)
	}
	first, err := f.store.Claim(f.ctx, at, run, "cont-1", now)
	if err != nil {
		t.Fatalf("first Claim: %v", err)
	}
	second, err := f.store.Claim(f.ctx, at, run, "cont-1", now)
	if err != nil {
		t.Fatalf("retry Claim with same claimant: %v", err)
	}
	if !reflect.DeepEqual(first, st) || !reflect.DeepEqual(second, st) {
		t.Fatal("same-claimant retry did not return the held state")
	}
}

func TestConcurrentContinuationsOneWins(t *testing.T) {
	f := newFixture(t)
	now := time.Unix(1_800_000_000, 0)
	at := threadID("iss-a", "thread-a")
	run := "run-race"
	st := sampleState(now)

	if err := f.store.Put(f.ctx, at, run, st); err != nil {
		t.Fatalf("Put: %v", err)
	}
	type result struct {
		st  heldstate.State
		err error
	}
	claimants := []string{"cont-a", "cont-b"}
	results := make(chan result, len(claimants))
	start := make(chan struct{})
	var wg sync.WaitGroup
	for _, claimant := range claimants {
		wg.Add(1)
		go func(claimant string) {
			defer wg.Done()
			<-start
			got, err := f.store.Claim(f.ctx, at, run, claimant, now)
			results <- result{st: got, err: err}
		}(claimant)
	}
	close(start)
	wg.Wait()
	close(results)

	var wins, expired int
	for res := range results {
		switch {
		case res.err == nil:
			wins++
			if !reflect.DeepEqual(res.st, st) {
				t.Fatal("winning claimant did not receive the held state")
			}
		case errors.Is(res.err, heldstate.ErrExpired):
			expired++
		default:
			t.Fatalf("unexpected Claim error: %v", res.err)
		}
	}
	if wins != 1 || expired != 1 {
		t.Fatalf("Claim race results: %d winners, %d expired; want 1 and 1", wins, expired)
	}
}

func TestHeldExpired(t *testing.T) {
	f := newFixture(t)
	now := time.Unix(1_800_000_000, 0)
	at := threadID("iss-a", "thread-a")
	run := "run-expired"
	st := sampleState(now)

	if err := f.store.Put(f.ctx, at, run, st); err != nil {
		t.Fatalf("Put: %v", err)
	}
	_, err := f.store.Claim(f.ctx, at, run, "cont-1", time.Unix(st.HeldUntil+1, 0))
	requireExpired(t, err)
}

func TestHeldOtherTenantKey(t *testing.T) {
	_, js := testenv.NATS(t)
	km := testenv.Keys(t)
	fA := newFixtureOn(t, js, km, "iss-a", "tenant-1")
	fB := newFixtureOn(t, js, km, "iss-b", "tenant-1")

	now := time.Unix(1_800_000_000, 0)
	at := threadID("iss-a", "thread-a")
	run := "run-other-tenant"
	st := sampleState(now)
	if err := fA.store.Put(fA.ctx, at, run, st); err != nil {
		t.Fatalf("Put: %v", err)
	}
	_, err := fB.store.Claim(fB.ctx, at, run, "cont-b", now)
	requireExpired(t, err)

	// Even if the sealed object is copied into the other tenant's bucket, it
	// must not become readable there.
	src := fA.objectStore()
	info, err := src.GetInfo(fA.ctx, at+"/"+run)
	if err != nil {
		t.Fatalf("GetInfo: %v", err)
	}
	raw, err := src.GetBytes(fA.ctx, at+"/"+run)
	if err != nil {
		t.Fatalf("GetBytes: %v", err)
	}
	dst := fB.objectStore()
	if _, err := dst.PutBytes(fB.ctx, at+"/"+run, raw); err != nil {
		t.Fatalf("copy object: %v", err)
	}
	if err := dst.UpdateMeta(fB.ctx, at+"/"+run, info.ObjectMeta); err != nil {
		t.Fatalf("copy object metadata: %v", err)
	}
	_, err = fB.store.Claim(fB.ctx, at, run, "cont-b", now)
	requireExpired(t, err)
}

func TestPeekDoesNotClaim(t *testing.T) {
	f := newFixture(t)
	now := time.Unix(1_800_000_000, 0)
	at := threadID("iss-a", "thread-a")
	run := "run-peek"
	st := sampleState(now)

	if err := f.store.Put(f.ctx, at, run, st); err != nil {
		t.Fatalf("Put: %v", err)
	}
	got, err := f.store.Peek(f.ctx, at, run, now)
	if err != nil {
		t.Fatalf("Peek unclaimed: %v", err)
	}
	if !reflect.DeepEqual(got, st) {
		t.Fatalf("Peek returned %+v, want %+v", got, st)
	}
	if _, err := f.store.Claim(f.ctx, at, run, "cont-1", now); err != nil {
		t.Fatalf("Claim after Peek: %v", err)
	}
	_, err = f.store.Peek(f.ctx, at, run, now)
	requireExpired(t, err)
	_, err = f.store.Peek(f.ctx, at, run, time.Unix(st.HeldUntil+1, 0))
	requireExpired(t, err)
}

func TestReleaseDeletesStateAndClaim(t *testing.T) {
	f := newFixture(t)
	now := time.Unix(1_800_000_000, 0)
	at := threadID("iss-a", "thread-a")
	run := "run-release"
	st := sampleState(now)

	if err := f.store.Put(f.ctx, at, run, st); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if _, err := f.store.Claim(f.ctx, at, run, "cont-1", now); err != nil {
		t.Fatalf("Claim: %v", err)
	}
	if err := f.store.Release(f.ctx, at, run, "other-cont"); err == nil {
		t.Fatal("Release by another claimant succeeded")
	}
	if _, err := f.store.Peek(f.ctx, at, run, now); !errors.Is(err, heldstate.ErrExpired) {
		t.Fatalf("object changed by a non-owner Release: %v", err)
	}
	if err := f.store.Release(f.ctx, at, run, "cont-1"); err != nil {
		t.Fatalf("Release: %v", err)
	}
	if _, err := f.objectStore().GetInfo(f.ctx, at+"/"+run); !errors.Is(err, jetstream.ErrObjectNotFound) {
		t.Fatalf("object still present after Release: %v", err)
	}
	if _, err := f.claimKV().Get(f.ctx, at+"."+run); !errors.Is(err, jetstream.ErrKeyNotFound) {
		t.Fatalf("claim still present after Release: %v", err)
	}
	_, err := f.store.Claim(f.ctx, at, run, "cont-1", now)
	requireExpired(t, err)
}

func TestClaimRaceWithRelease(t *testing.T) {
	f := newFixture(t)
	now := time.Unix(1_800_000_000, 0)
	at := threadID("iss-a", "thread-a")
	run := "run-claim-race"
	st := sampleState(now)
	if err := f.store.Put(f.ctx, at, run, st); err != nil {
		t.Fatalf("Put: %v", err)
	}
	var inHook bool
	restore := heldstate.SetBeforeClaimCreateForTest(f.store, func(ctx context.Context, gotAt, gotRun string) {
		if inHook {
			return
		}
		inHook = true
		defer func() { inHook = false }()
		if _, err := f.store.Claim(ctx, gotAt, gotRun, "cont-a", now); err != nil {
			t.Fatalf("A Claim: %v", err)
		}
		if err := f.store.Release(ctx, gotAt, gotRun, "cont-a"); err != nil {
			t.Fatalf("A Release: %v", err)
		}
	})
	defer restore()

	_, err := f.store.Claim(f.ctx, at, run, "cont-b", now)
	requireExpired(t, err)
	// B finds the state released and deletes its own marker again (Kin's
	// Task 8 review, item 1a): no orphaned claim is left behind, and a later
	// claimant still finds the state gone.
	if _, err := f.claimKV().Get(f.ctx, at+"."+run); !errors.Is(err, jetstream.ErrKeyNotFound) {
		t.Fatalf("B claim marker after an expired Claim = %v, want deleted", err)
	}
	restore()
	_, err = f.store.Claim(f.ctx, at, run, "cont-c", now)
	requireExpired(t, err)
}

func TestClaimRejectsObjectDeletedAfterRead(t *testing.T) {
	f := newFixture(t)
	now := time.Unix(1_800_000_000, 0)
	at := threadID("iss-a", "thread-a")
	run := "run-deleted-after-read"
	st := sampleState(now)
	if err := f.store.Put(f.ctx, at, run, st); err != nil {
		t.Fatalf("Put: %v", err)
	}
	restore := heldstate.SetAfterClaimReadForTest(f.store, func(ctx context.Context, gotAt, gotRun string) {
		if err := f.objectStore().Delete(ctx, gotAt+"/"+gotRun); err != nil {
			t.Fatalf("delete object after read: %v", err)
		}
	})
	defer restore()
	_, err := f.store.Claim(f.ctx, at, run, "cont-1", now)
	requireExpired(t, err)
}

func TestShredMakesHeldExpired(t *testing.T) {
	f := newFixture(t)
	now := time.Unix(1_800_000_000, 0)
	at := threadID("iss-a", "thread-a")
	run := "run-shred"
	st := sampleState(now)
	if err := f.store.Put(f.ctx, at, run, st); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if err := f.keys.DestroyThreadKey(f.ctx, at); err != nil {
		t.Fatalf("DestroyThreadKey: %v", err)
	}
	_, err := f.store.Claim(f.ctx, at, run, "cont-1", now)
	requireExpired(t, err)
	_, err = f.store.Peek(f.ctx, at, run, now)
	requireExpired(t, err)
}

func TestHeldAddressBinding(t *testing.T) {
	f := newFixture(t)
	now := time.Unix(1_800_000_000, 0)
	at := threadID("iss-a", "thread-a")
	runA := "run-a"
	runB := "run-b"
	st := sampleState(now)
	if err := f.store.Put(f.ctx, at, runA, st); err != nil {
		t.Fatalf("Put: %v", err)
	}
	os := f.objectStore()
	info, err := os.GetInfo(f.ctx, at+"/"+runA)
	if err != nil {
		t.Fatalf("GetInfo: %v", err)
	}
	raw, err := os.GetBytes(f.ctx, at+"/"+runA)
	if err != nil {
		t.Fatalf("GetBytes: %v", err)
	}
	if _, err := os.Put(f.ctx, jetstream.ObjectMeta{
		Name:     at + "/" + runB,
		Metadata: info.Metadata,
	}, bytes.NewReader(raw)); err != nil {
		t.Fatalf("copy object to another run name: %v", err)
	}
	_, err = f.store.Claim(f.ctx, at, runB, "cont-1", now)
	requireExpired(t, err)
	_, err = f.store.Peek(f.ctx, at, runB, now)
	requireExpired(t, err)
}

func TestHeldAddressBindingAlone(t *testing.T) {
	f := newFixture(t)
	now := time.Unix(1_800_000_000, 0)
	at := threadID("iss-a", "thread-a")
	run := "run-right"
	wrongRun := "run-wrong"
	st := sampleState(now)
	if err := heldstate.ReSealWithAddressForTest(f.ctx, f.store, at, run, wrongRun, st); err != nil {
		t.Fatalf("ReSealWithAddressForTest: %v", err)
	}
	_, err := f.store.Claim(f.ctx, at, run, "cont-1", now)
	requireExpired(t, err)
	_, err = f.store.Peek(f.ctx, at, run, now)
	requireExpired(t, err)
}

func TestClaimRejectsTamperedMetadataHeldUntil(t *testing.T) {
	f := newFixture(t)
	now := time.Unix(1_800_000_000, 0)
	at := threadID("iss-a", "thread-a")
	run := "run-tampered-metadata"
	st := sampleState(now)
	if err := f.store.Put(f.ctx, at, run, st); err != nil {
		t.Fatalf("Put: %v", err)
	}
	info, err := f.objectStore().GetInfo(f.ctx, at+"/"+run)
	if err != nil {
		t.Fatalf("GetInfo: %v", err)
	}
	meta := make(map[string]string, len(info.Metadata))
	for k, v := range info.Metadata {
		meta[k] = v
	}
	meta["ar-held-until"] = "9999999999"
	if err := f.objectStore().UpdateMeta(f.ctx, at+"/"+run, jetstream.ObjectMeta{
		Name:     at + "/" + run,
		Metadata: meta,
	}); err != nil {
		t.Fatalf("tamper metadata: %v", err)
	}
	_, err = f.store.Claim(f.ctx, at, run, "cont-1", now)
	requireExpired(t, err)
	_, err = f.store.Peek(f.ctx, at, run, now)
	requireExpired(t, err)
}

func TestDiscardDeletesStateAndClaim(t *testing.T) {
	f := newFixture(t)
	now := time.Unix(1_800_000_000, 0)
	at := threadID("iss-a", "thread-a")
	run := "run-discard"
	st := sampleState(now)
	if err := f.store.Put(f.ctx, at, run, st); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if _, err := f.store.Claim(f.ctx, at, run, "cont-1", now); err != nil {
		t.Fatalf("Claim: %v", err)
	}
	if err := f.store.Discard(f.ctx, at, run); err != nil {
		t.Fatalf("Discard: %v", err)
	}
	if _, err := f.objectStore().GetInfo(f.ctx, at+"/"+run); !errors.Is(err, jetstream.ErrObjectNotFound) {
		t.Fatalf("object still present after Discard: %v", err)
	}
	if _, err := f.claimKV().Get(f.ctx, at+"."+run); !errors.Is(err, jetstream.ErrKeyNotFound) {
		t.Fatalf("claim still present after Discard: %v", err)
	}
	if err := f.store.Discard(f.ctx, at, run); err != nil {
		t.Fatalf("idempotent Discard: %v", err)
	}
	_, err := f.store.Claim(f.ctx, at, run, "cont-1", now)
	requireExpired(t, err)
}

type failingUnwrapKM struct {
	keyring.KeyManager
}

func (failingUnwrapKM) UnwrapDEK(context.Context, keyring.WrappedDEK) (keyring.DEK, error) {
	return keyring.DEK{}, errors.New("fake keyring unavailable")
}

func TestKeyringUnreachableIsUnavailable(t *testing.T) {
	_, js := testenv.NATS(t)
	km := failingUnwrapKM{KeyManager: testenv.Keys(t)}
	f := newFixtureOn(t, js, km, "iss-a", "tenant-1")
	now := time.Unix(1_800_000_000, 0)
	at := threadID("iss-a", "thread-a")
	run := "run-keyring-down"
	st := sampleState(now)
	if err := f.store.Put(f.ctx, at, run, st); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if _, err := f.store.Claim(f.ctx, at, run, "cont-1", now); !errors.Is(err, heldstate.ErrUnavailable) || errors.Is(err, heldstate.ErrExpired) {
		t.Fatalf("Claim error = %v, want ErrUnavailable only", err)
	}
	if _, err := f.store.Peek(f.ctx, at, run, now); !errors.Is(err, heldstate.ErrUnavailable) || errors.Is(err, heldstate.ErrExpired) {
		t.Fatalf("Peek error = %v, want ErrUnavailable only", err)
	}
}

type failingClaimKV struct {
	jetstream.KeyValue
}

func (failingClaimKV) Create(context.Context, string, []byte, ...jetstream.KVCreateOpt) (uint64, error) {
	return 0, errors.New("fake claim KV unavailable")
}

func TestKVUnreachableIsUnavailable(t *testing.T) {
	f := newFixture(t)
	now := time.Unix(1_800_000_000, 0)
	at := threadID("iss-a", "thread-a")
	run := "run-kv-down"
	st := sampleState(now)
	if err := f.store.Put(f.ctx, at, run, st); err != nil {
		t.Fatalf("Put: %v", err)
	}
	restore := heldstate.SetClaimsForTest(f.store, failingClaimKV{KeyValue: f.claimKV()})
	defer restore()
	if _, err := f.store.Claim(f.ctx, at, run, "cont-1", now); !errors.Is(err, heldstate.ErrUnavailable) || errors.Is(err, heldstate.ErrExpired) {
		t.Fatalf("Claim error = %v, want ErrUnavailable only", err)
	}
}

type failingObjectStore struct {
	jetstream.ObjectStore
}

func (failingObjectStore) Get(context.Context, string, ...jetstream.GetObjectOpt) (jetstream.ObjectResult, error) {
	return nil, errors.New("fake object store unavailable")
}

func TestObjectStoreUnreachableIsUnavailable(t *testing.T) {
	f := newFixture(t)
	now := time.Unix(1_800_000_000, 0)
	at := threadID("iss-a", "thread-a")
	run := "run-objects-down"
	st := sampleState(now)
	if err := f.store.Put(f.ctx, at, run, st); err != nil {
		t.Fatalf("Put: %v", err)
	}
	restore := heldstate.SetObjectsForTest(f.store, failingObjectStore{ObjectStore: f.objectStore()})
	defer restore()
	if _, err := f.store.Claim(f.ctx, at, run, "cont-1", now); !errors.Is(err, heldstate.ErrUnavailable) || errors.Is(err, heldstate.ErrExpired) {
		t.Fatalf("Claim error = %v, want ErrUnavailable only", err)
	}
	if _, err := f.store.Peek(f.ctx, at, run, now); !errors.Is(err, heldstate.ErrUnavailable) || errors.Is(err, heldstate.ErrExpired) {
		t.Fatalf("Peek error = %v, want ErrUnavailable only", err)
	}
}

func TestRejectsInvalidIDs(t *testing.T) {
	_, js := testenv.NATS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if _, err := heldstate.Open(ctx, js, nil, tenancy.KeyFor("iss-a", "tenant-1")); err == nil {
		t.Fatal("Open accepted nil run keys")
	}
	if _, err := heldstate.Open(ctx, js, &runkeys.Keys{}, tenancy.Key{}); err == nil {
		t.Fatal("Open accepted the zero tenant key")
	}
	f := newFixture(t)
	bad := []string{"", "a.b", "a b", "a/b", string(bytes.Repeat([]byte("x"), 65))}
	for _, id := range bad {
		st := sampleState(time.Unix(1_800_000_000, 0))
		if err := f.store.Put(f.ctx, id, "run-1", st); err == nil {
			t.Fatalf("Put accepted thread %q", id)
		}
		if err := f.store.Put(f.ctx, "at_ok", id, st); err == nil {
			t.Fatalf("Put accepted run %q", id)
		}
		if _, err := f.store.Claim(f.ctx, id, "run-1", "cont", time.Now()); err == nil {
			t.Fatalf("Claim accepted thread %q", id)
		}
		if _, err := f.store.Claim(f.ctx, "at_ok", id, "cont", time.Now()); err == nil {
			t.Fatalf("Claim accepted run %q", id)
		}
		if _, err := f.store.Claim(f.ctx, "at_ok", "run-1", id, time.Now()); err == nil {
			t.Fatalf("Claim accepted claimant %q", id)
		}
		if _, err := f.store.Peek(f.ctx, id, "run-1", time.Now()); err == nil {
			t.Fatalf("Peek accepted thread %q", id)
		}
		if err := f.store.Release(f.ctx, id, "run-1", "cont"); err == nil {
			t.Fatalf("Release accepted thread %q", id)
		}
		if err := f.store.Discard(f.ctx, id, "run-1"); err == nil {
			t.Fatalf("Discard accepted thread %q", id)
		}
		if err := f.store.Discard(f.ctx, "at_ok", id); err == nil {
			t.Fatalf("Discard accepted run %q", id)
		}
	}
}

// TestUnclaimKeepsStateClaimable proves a continuation whose re-check failed
// after Claim can give its claim back without consuming the state: another
// claimant may then claim it, an Unclaim by someone other than the owner
// changes nothing, and a repeated Unclaim is a no-op (Task 8, R3-4).
func TestUnclaimKeepsStateClaimable(t *testing.T) {
	f := newFixture(t)
	now := time.Unix(1_800_000_000, 0)
	at := threadID("iss-a", "thread-a")
	run := "run-unclaim"
	st := sampleState(now)
	if err := f.store.Put(f.ctx, at, run, st); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if _, err := f.store.Claim(f.ctx, at, run, "cont-1", now); err != nil {
		t.Fatalf("Claim: %v", err)
	}
	if err := f.store.Unclaim(f.ctx, at, run, "cont-2"); !errors.Is(err, heldstate.ErrExpired) {
		t.Fatalf("Unclaim by another claimant = %v, want ErrExpired", err)
	}
	_, err := f.store.Peek(f.ctx, at, run, now)
	requireExpired(t, err)
	if err := f.store.Unclaim(f.ctx, at, run, "cont-1"); err != nil {
		t.Fatalf("Unclaim: %v", err)
	}
	if err := f.store.Unclaim(f.ctx, at, run, "cont-1"); err != nil {
		t.Fatalf("repeated Unclaim: %v", err)
	}
	if _, err := f.objectStore().GetInfo(f.ctx, at+"/"+run); err != nil {
		t.Fatalf("object removed by Unclaim: %v", err)
	}
	if got, err := f.store.Peek(f.ctx, at, run, now); err != nil || !reflect.DeepEqual(got, st) {
		t.Fatalf("Peek after Unclaim = %+v, %v; want the state", got, err)
	}
	if got, err := f.store.Claim(f.ctx, at, run, "cont-2", now); err != nil || !reflect.DeepEqual(got, st) {
		t.Fatalf("Claim by another continuation after Unclaim = %+v, %v; want the state", got, err)
	}
}

// TestClaimExpiredDropsOwnMarker proves a Claim that creates its marker and
// then finds the state past HeldUntil or gone deletes its own marker, so no
// orphaned claim keeps the hold sweeper from ending the held run. Another
// claimant's marker is never removed.
func TestClaimExpiredDropsOwnMarker(t *testing.T) {
	f := newFixture(t)
	now := time.Unix(1_800_000_000, 0)
	at := threadID("iss-a", "thread-a")

	t.Run("past held_until", func(t *testing.T) {
		run := "run-claim-late"
		st := sampleState(now)
		if err := f.store.Put(f.ctx, at, run, st); err != nil {
			t.Fatalf("Put: %v", err)
		}
		_, err := f.store.Claim(f.ctx, at, run, "cont-1", time.Unix(st.HeldUntil+1, 0))
		requireExpired(t, err)
		if _, err := f.claimKV().Get(f.ctx, at+"."+run); !errors.Is(err, jetstream.ErrKeyNotFound) {
			t.Fatalf("claim marker after an expired Claim = %v, want none", err)
		}
	})

	t.Run("object gone", func(t *testing.T) {
		run := "run-claim-gone"
		_, err := f.store.Claim(f.ctx, at, run, "cont-1", now)
		requireExpired(t, err)
		if _, err := f.claimKV().Get(f.ctx, at+"."+run); !errors.Is(err, jetstream.ErrKeyNotFound) {
			t.Fatalf("claim marker after a Claim of an absent state = %v, want none", err)
		}
	})

	t.Run("another claimant's marker stays", func(t *testing.T) {
		run := "run-claim-other"
		st := sampleState(now)
		if err := f.store.Put(f.ctx, at, run, st); err != nil {
			t.Fatalf("Put: %v", err)
		}
		if _, err := f.store.Claim(f.ctx, at, run, "cont-1", now); err != nil {
			t.Fatalf("Claim: %v", err)
		}
		_, err := f.store.Claim(f.ctx, at, run, "cont-2", time.Unix(st.HeldUntil+1, 0))
		requireExpired(t, err)
		entry, err := f.claimKV().Get(f.ctx, at+"."+run)
		if err != nil || string(entry.Value()) != "cont-1" {
			t.Fatalf("first claimant's marker = %v; want it kept", err)
		}
	})
}

// TestRetireBlocksLaterClaim proves Retire takes the claim marker itself before
// it removes the state, so a continuation's Claim racing the hold sweeper
// either holds the claim first (Retire reports it and removes nothing) or
// finds the state gone; the held action can never run after a retire.
func TestRetireBlocksLaterClaim(t *testing.T) {
	f := newFixture(t)
	now := time.Unix(1_800_000_000, 0)
	at := threadID("iss-a", "thread-a")

	t.Run("unclaimed state is retired", func(t *testing.T) {
		run := "run-retire"
		if err := f.store.Put(f.ctx, at, run, sampleState(now)); err != nil {
			t.Fatalf("Put: %v", err)
		}
		restore := heldstate.SetAfterRetireMarkForTest(f.store, func(ctx context.Context, at, run string) {
			_, err := f.store.Claim(ctx, at, run, "cont-late", now)
			requireExpired(t, err)
		})
		holder, err := f.store.Retire(f.ctx, at, run, "sweeper")
		restore()
		if err != nil || holder != "" {
			t.Fatalf("Retire = %q, %v; want retired", holder, err)
		}
		if _, err := f.objectStore().GetInfo(f.ctx, at+"/"+run); !errors.Is(err, jetstream.ErrObjectNotFound) {
			t.Fatalf("object after Retire: %v", err)
		}
		if _, err := f.claimKV().Get(f.ctx, at+"."+run); !errors.Is(err, jetstream.ErrKeyNotFound) {
			t.Fatalf("marker after Retire: %v", err)
		}
		_, err = f.store.Claim(f.ctx, at, run, "cont-2", now)
		requireExpired(t, err)
		if holder, err := f.store.Retire(f.ctx, at, run, "sweeper"); err != nil || holder != "" {
			t.Fatalf("repeated Retire = %q, %v; want a no-op", holder, err)
		}
	})

	t.Run("claimed state is reported, not removed", func(t *testing.T) {
		run := "run-retire-claimed"
		if err := f.store.Put(f.ctx, at, run, sampleState(now)); err != nil {
			t.Fatalf("Put: %v", err)
		}
		if _, err := f.store.Claim(f.ctx, at, run, "cont-1", now); err != nil {
			t.Fatalf("Claim: %v", err)
		}
		holder, err := f.store.Retire(f.ctx, at, run, "sweeper")
		if err != nil || holder != "cont-1" {
			t.Fatalf("Retire = %q, %v; want holder cont-1", holder, err)
		}
		if _, err := f.objectStore().GetInfo(f.ctx, at+"/"+run); err != nil {
			t.Fatalf("Retire removed a claimed object: %v", err)
		}
	})
}
