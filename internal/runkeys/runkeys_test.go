package runkeys_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/keyring"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/runkeys"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

type fixture struct {
	ctx context.Context
	js  jetstream.JetStream
	km  keyring.KeyManager
	tk  tenancy.Key
	k   *runkeys.Keys
}

func newFixture(t *testing.T, iss, rawTenant string) *fixture {
	t.Helper()
	_, js := testenv.NATS(t)
	km := testenv.Keys(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	tk := tenancy.KeyFor(iss, rawTenant)
	k, err := runkeys.Open(ctx, js, km, tk)
	if err != nil {
		t.Fatalf("open runkeys: %v", err)
	}
	return &fixture{ctx: ctx, js: js, km: km, tk: tk, k: k}
}

func threadID(iss, rawThread string) string {
	return appauth.InternalThreadID(iss, rawThread)
}

func TestRunKeyBoundToRun(t *testing.T) {
	f := newFixture(t, "iss-a", "tenant-1")
	other := newFixture(t, "iss-b", "tenant-1") // same raw tenant, other issuer

	ktA := threadID("iss-a", "thread-a")
	ktB := threadID("iss-a", "thread-b")
	runA := "run-a"
	runB := "run-b"

	dek, sealed, err := f.k.NewRunKey(f.ctx, ktA, runA)
	if err != nil {
		t.Fatalf("NewRunKey: %v", err)
	}
	defer dek.Destroy()

	got, err := f.k.OpenRunKey(f.ctx, ktA, runA, sealed)
	if err != nil {
		t.Fatalf("OpenRunKey same target: %v", err)
	}
	if !got.Equal(dek) {
		t.Fatal("OpenRunKey returned a different DEK")
	}
	got.Destroy()

	if got, err := f.k.OpenRunKey(f.ctx, ktA, runB, sealed); err == nil {
		got.Destroy()
		t.Fatal("sealed run key opened as another run")
	}
	// Give ktB its own thread key so the refusal is from the address binding,
	// not from a missing key record.
	ktBKey, err := f.k.ThreadKey(f.ctx, ktB)
	if err != nil {
		t.Fatalf("ktB ThreadKey: %v", err)
	}
	ktBKey.Destroy()
	if got, err := f.k.OpenRunKey(f.ctx, ktB, runA, sealed); err == nil {
		got.Destroy()
		t.Fatal("sealed run key opened under another thread")
	}
	// Give the other tenant key its own thread key so the refusal is from the
	// binding, not from a missing key record.
	otherThreadKey, err := other.k.ThreadKey(other.ctx, ktA)
	if err != nil {
		t.Fatalf("other tenant ThreadKey: %v", err)
	}
	otherThreadKey.Destroy()
	if got, err := other.k.OpenRunKey(other.ctx, ktA, runA, sealed); err == nil {
		got.Destroy()
		t.Fatal("sealed run key opened under another tenant key")
	}
}

func checkKeyMissing(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("expected an error")
	}
	if errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("unexpected timeout: %v", err)
	}
}

func TestThreadKeyCreatedOnce(t *testing.T) {
	f := newFixture(t, "iss-a", "tenant-1")
	at := threadID("iss-a", "thread-a")

	kv, err := f.js.KeyValue(f.ctx, "threadkeys-"+f.tk.String())
	if err != nil {
		t.Fatalf("open threadkeys bucket: %v", err)
	}
	dek, wrapped, err := f.km.GenerateDEK(f.ctx, natsx.WorkspaceKEKID(f.tk), keyring.KeyID("runkeys:thread:"+at))
	if err != nil {
		t.Fatalf("GenerateDEK: %v", err)
	}
	defer dek.Destroy()
	raw, err := wrapped.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	rev, err := kv.Put(f.ctx, at, raw)
	if err != nil {
		t.Fatalf("write thread key record: %v", err)
	}

	got, err := f.k.ThreadKey(f.ctx, at)
	if err != nil {
		t.Fatalf("ThreadKey: %v", err)
	}
	if !got.Equal(dek) {
		got.Destroy()
		t.Fatal("ThreadKey did not return the recorded key")
	}
	got.Destroy()

	entry, err := kv.Get(f.ctx, at)
	if err != nil {
		t.Fatalf("read thread key revision: %v", err)
	}
	if entry.Revision() != rev {
		t.Fatalf("ThreadKey changed the record revision from %d to %d", rev, entry.Revision())
	}
}

func TestThreadKeyConcurrentCreate(t *testing.T) {
	f := newFixture(t, "iss-a", "tenant-1")
	at := threadID("iss-a", "thread-concurrent")

	const callers = 8
	type result struct {
		dek keyring.DEK
		err error
	}
	results := make(chan result, callers)
	start := make(chan struct{})
	for i := 0; i < callers; i++ {
		go func() {
			<-start
			dek, err := f.k.ThreadKey(f.ctx, at)
			results <- result{dek: dek, err: err}
		}()
	}
	close(start)

	var all []keyring.DEK
	defer func() {
		for i := range all {
			all[i].Destroy()
		}
	}()
	for i := 0; i < callers; i++ {
		res := <-results
		if res.err != nil {
			t.Fatalf("ThreadKey: %v", res.err)
		}
		all = append(all, res.dek)
	}
	for i := 1; i < len(all); i++ {
		if !all[i].Equal(all[0]) {
			t.Fatal("concurrent ThreadKey calls returned different keys")
		}
	}
}

func TestThreadKeyLosesCreateRace(t *testing.T) {
	f := newFixture(t, "iss-a", "tenant-1")
	at := threadID("iss-a", "thread-race")

	kv, err := f.js.KeyValue(f.ctx, "threadkeys-"+f.tk.String())
	if err != nil {
		t.Fatalf("open threadkeys bucket: %v", err)
	}
	competitor, wrapped, err := f.km.GenerateDEK(f.ctx, natsx.WorkspaceKEKID(f.tk), keyring.KeyID("runkeys:thread:"+at))
	if err != nil {
		t.Fatalf("GenerateDEK: %v", err)
	}
	defer competitor.Destroy()
	raw, err := wrapped.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	restore := runkeys.SetBeforeCreateForTest(f.k, func(ctx context.Context, gotAt string) error {
		if gotAt != at {
			return errors.New("hook called for unexpected thread")
		}
		_, err := kv.Put(ctx, gotAt, raw)
		return err
	})
	defer restore()

	got, err := f.k.ThreadKey(f.ctx, at)
	if err != nil {
		t.Fatalf("ThreadKey: %v", err)
	}
	defer got.Destroy()
	if !got.Equal(competitor) {
		t.Fatal("ThreadKey did not return the competing key after losing the create race")
	}
}

func TestWorkspaceWrapRefusedAsRunKey(t *testing.T) {
	f := newFixture(t, "iss-a", "tenant-1")
	at := "at_collision"

	store, err := natsx.WorkspaceBucket(f.ctx, f.js, f.tk, f.km)
	if err != nil {
		t.Fatalf("WorkspaceBucket: %v", err)
	}
	workspaceDEK, wrapped, err := store.ThreadKey(f.ctx, "thread-"+at)
	if err != nil {
		t.Fatalf("workspace ThreadKey: %v", err)
	}
	workspaceDEK.Destroy()
	raw, err := wrapped.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	kv, err := f.js.KeyValue(f.ctx, "threadkeys-"+f.tk.String())
	if err != nil {
		t.Fatalf("open threadkeys bucket: %v", err)
	}
	if _, err := kv.Put(f.ctx, at, raw); err != nil {
		t.Fatalf("write colliding record: %v", err)
	}

	got, err := f.k.ThreadKey(f.ctx, at)
	if err == nil {
		got.Destroy()
		t.Fatal("ThreadKey accepted a workspace wrapped DEK as the runkeys thread key")
	}
	if !errors.Is(err, runkeys.ErrThreadKeyMismatch) {
		t.Fatalf("ThreadKey error = %v, want ErrThreadKeyMismatch", err)
	}
}

func TestDestroyThreadKeyKillsRunKeys(t *testing.T) {
	f := newFixture(t, "iss-a", "tenant-1")
	atA := threadID("iss-a", "thread-a")
	atB := threadID("iss-a", "thread-b")

	runA1, sealedA1, err := f.k.NewRunKey(f.ctx, atA, "run-a1")
	if err != nil {
		t.Fatalf("NewRunKey A1: %v", err)
	}
	runA1.Destroy()
	runA2, sealedA2, err := f.k.NewRunKey(f.ctx, atA, "run-a2")
	if err != nil {
		t.Fatalf("NewRunKey A2: %v", err)
	}
	runA2.Destroy()
	runB, sealedB, err := f.k.NewRunKey(f.ctx, atB, "run-b")
	if err != nil {
		t.Fatalf("NewRunKey B: %v", err)
	}
	runB.Destroy()

	if err := f.k.DestroyThreadKey(f.ctx, atA); err != nil {
		t.Fatalf("DestroyThreadKey: %v", err)
	}
	for name, sealed := range map[string][]byte{"run-a1": sealedA1, "run-a2": sealedA2} {
		got, err := f.k.OpenRunKey(f.ctx, atA, name, sealed)
		if err == nil {
			got.Destroy()
			t.Fatalf("OpenRunKey for %s succeeded after DestroyThreadKey", name)
		}
		checkKeyMissing(t, err)
	}

	// Another thread's key is untouched.
	gotB, err := f.k.OpenRunKey(f.ctx, atB, "run-b", sealedB)
	if err != nil {
		t.Fatalf("OpenRunKey for another thread after destroy: %v", err)
	}
	gotB.Destroy()
}

func TestDestroyThreadKeyLeavesNoHistory(t *testing.T) {
	f := newFixture(t, "iss-a", "tenant-1")
	at := threadID("iss-a", "thread-a")

	dek, err := f.k.ThreadKey(f.ctx, at)
	if err != nil {
		t.Fatalf("ThreadKey: %v", err)
	}
	dek.Destroy()

	bucket := "threadkeys-" + f.tk.String()
	kv, err := f.js.KeyValue(f.ctx, bucket)
	if err != nil {
		t.Fatalf("open threadkeys bucket: %v", err)
	}
	entry, err := kv.Get(f.ctx, at)
	if err != nil {
		t.Fatalf("read thread key record: %v", err)
	}
	wrappedBytes := bytes.Clone(entry.Value())

	if err := f.k.DestroyThreadKey(f.ctx, at); err != nil {
		t.Fatalf("DestroyThreadKey: %v", err)
	}

	if _, err := kv.Get(f.ctx, at); err == nil ||
		(!errors.Is(err, jetstream.ErrKeyNotFound) && !errors.Is(err, jetstream.ErrKeyDeleted)) {
		t.Fatalf("thread key still readable after destroy: %v", err)
	}
	history, err := kv.History(f.ctx, at)
	if err != nil && !errors.Is(err, jetstream.ErrKeyNotFound) {
		t.Fatalf("thread key history: %v", err)
	}
	for _, h := range history {
		if bytes.Contains(h.Value(), wrappedBytes) {
			t.Fatal("thread key history still contains the wrapped key")
		}
	}

	stream, err := f.js.Stream(f.ctx, "KV_"+bucket)
	if err != nil {
		t.Fatalf("open backing stream: %v", err)
	}
	subject := "$KV." + bucket + "." + at
	if msg, err := stream.GetLastMsgForSubject(f.ctx, subject); err == nil {
		t.Fatalf("backing stream still has a message for the subject: %+v", msg)
	} else if !errors.Is(err, jetstream.ErrMsgNotFound) {
		t.Fatalf("check backing stream: %v", err)
	}
}

func TestRejectsInvalidIDs(t *testing.T) {
	_, js := testenv.NATS(t)
	km := testenv.Keys(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)

	if _, err := runkeys.Open(ctx, js, km, tenancy.Key{}); err == nil {
		t.Fatal("Open accepted the zero tenant key")
	}
	k, err := runkeys.Open(ctx, js, km, tenancy.KeyFor("iss-a", "tenant-1"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	bad := []string{"", "a.b", "a b", strings.Repeat("x", 65)}
	for _, id := range bad {
		if dek, err := k.ThreadKey(ctx, id); err == nil {
			dek.Destroy()
			t.Fatalf("ThreadKey accepted %q", id)
		}
		if dek, _, err := k.NewRunKey(ctx, id, "run-1"); err == nil {
			dek.Destroy()
			t.Fatalf("NewRunKey accepted thread %q", id)
		}
		if dek, _, err := k.NewRunKey(ctx, "at_ok", id); err == nil {
			dek.Destroy()
			t.Fatalf("NewRunKey accepted run %q", id)
		}
		if dek, err := k.OpenRunKey(ctx, id, "run-1", []byte{1}); err == nil {
			dek.Destroy()
			t.Fatalf("OpenRunKey accepted thread %q", id)
		}
		if dek, err := k.OpenRunKey(ctx, "at_ok", id, []byte{1}); err == nil {
			dek.Destroy()
			t.Fatalf("OpenRunKey accepted run %q", id)
		}
		if err := k.DestroyThreadKey(ctx, id); err == nil {
			t.Fatalf("DestroyThreadKey accepted %q", id)
		}
	}
}
