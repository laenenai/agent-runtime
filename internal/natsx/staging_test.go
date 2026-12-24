package natsx_test

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// TestFinalizeStagedObject exercises the write-once boundary: a node leaves
// only chunks, and the runtime authenticates those chunks before publishing
// either their object metadata or the current pointer. A bad digest is removed
// by the runtime and is never visible as an object.
func TestFinalizeStagedObject(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	tk := tenancy.KeyFor("https://issuer.test", "t1")
	km := testKeysContext(ctx, t)
	core, err := natsx.WorkspaceBucket(ctx, js, tk, km)
	if err != nil {
		t.Fatal(err)
	}
	dek, wrapped, err := core.ThreadKey(ctx, "th1")
	if err != nil {
		t.Fatal(err)
	}
	base, err := natsx.WorkspaceBucket(ctx, js, tk, nil)
	if err != nil {
		t.Fatal(err)
	}
	node, err := base.WithSessionKey("th1", "claim1", dek, wrapped)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := js.ObjectStore(ctx, "ws-"+tk.String())
	if err != nil {
		t.Fatal(err)
	}
	const name = "outputs/s1/job1.log"
	info, err := node.Put(ctx, tk, "th1", name, strings.NewReader("payload"))
	if err != nil {
		t.Fatalf("node stage: %v", err)
	}
	if info.Staged == nil || info.Staged.Name != name {
		t.Fatalf("staged result = %+v", info.Staged)
	}
	parts := strings.Split(info.Staged.Staging, "/")
	if len(parts) != 3 || parts[0] != "th1" || parts[1] != "claim1" || !natsx.ValidID(parts[2]) {
		t.Fatalf("staging name = %q, want th1/claim1/<nuid>", info.Staged.Staging)
	}
	for _, object := range []string{name, info.Staged.Staging} {
		if _, err := raw.GetInfo(ctx, object); !errors.Is(err, jetstream.ErrObjectNotFound) {
			t.Fatalf("node exposed %s before runtime finalization: %v", object, err)
		}
	}

	under := *info.Staged
	under.Chunks = 0
	under.CipherBytes = 0
	under.Digest = "SHA-256=47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU="
	if err := core.FinalizeStaged(ctx, tk, "th1", "claim1", &under); !errors.Is(err, natsx.ErrObjectDigest) {
		t.Fatalf("under-reported chunk count = %v, want ErrObjectDigest", err)
	}

	info, err = node.Put(ctx, tk, "th1", name, strings.NewReader("payload"))
	if err != nil {
		t.Fatalf("node restage for wrong digest: %v", err)
	}
	parts = strings.Split(info.Staged.Staging, "/")
	bad := *info.Staged
	bad.Digest = "SHA-256=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	if err := core.FinalizeStaged(ctx, tk, "th1", "claim1", &bad); !errors.Is(err, natsx.ErrObjectDigest) {
		t.Fatalf("wrong digest finalization = %v, want ErrObjectDigest", err)
	}
	for _, object := range []string{name, bad.Staging} {
		if _, err := raw.Get(ctx, object); !errors.Is(err, jetstream.ErrObjectNotFound) {
			t.Fatalf("wrong digest exposed %s: %v", object, err)
		}
	}
	stream, err := js.Stream(ctx, "OBJ_ws-"+tk.String())
	if err != nil {
		t.Fatal(err)
	}
	chunkSubject := "$O.ws-" + tk.String() + ".C." + parts[2]
	if _, err := stream.GetLastMsgForSubject(ctx, chunkSubject); !errors.Is(err, jetstream.ErrMsgNotFound) {
		t.Fatalf("wrong-digest chunks remain: %v", err)
	}

	info, err = node.Put(ctx, tk, "th1", name, strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	if err := core.FinalizeStaged(ctx, tk, "th1", "claim1", info.Staged); err != nil {
		t.Fatalf("runtime finalization: %v", err)
	}
	rc, err := core.Get(ctx, tk, "th1", name)
	if err != nil {
		t.Fatalf("read finalized pointer: %v", err)
	}
	got, err := io.ReadAll(rc)
	if err == nil {
		err = rc.Close()
	}
	if err != nil || string(got) != "payload" {
		t.Fatalf("finalized object = %q, %v", got, err)
	}
	stat, err := core.Stat(ctx, tk, "th1", name)
	if err != nil || stat.Size != int64(len("payload")) || stat.Name != name {
		t.Fatalf("finalized stat = %+v, %v", stat, err)
	}
	infos, err := core.List(ctx, tk)
	if err != nil {
		t.Fatalf("finalized list: %v", err)
	}
	staging := info.Staged.Staging
	found := false
	for _, listed := range infos {
		if listed.Name == staging {
			t.Fatalf("finalized list exposed immutable body: %+v", infos)
		}
		if listed.Name == name {
			found = true
			if listed.Size != int64(len("payload")) {
				t.Fatalf("finalized list size = %d, want %d", listed.Size, len("payload"))
			}
		}
	}
	if !found {
		t.Fatalf("finalized list omitted current pointer: %+v", infos)
	}

	// A redelivery may disagree with an already-completed side effect. It must
	// not let an invalid duplicate erase the live immutable body.
	duplicate := *info.Staged
	duplicate.Digest = "SHA-256=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	if err := core.FinalizeStaged(ctx, tk, "th1", "claim1", &duplicate); err != nil {
		t.Fatalf("duplicate finalization damaged the live object: %v", err)
	}
	rc, err = core.Get(ctx, tk, "th1", name)
	if err != nil {
		t.Fatalf("read after invalid duplicate: %v", err)
	}
	got, err = io.ReadAll(rc)
	if err == nil {
		err = rc.Close()
	}
	if err != nil || string(got) != "payload" {
		t.Fatalf("object after invalid duplicate = %q, %v", got, err)
	}
	if err := core.Delete(ctx, tk, "th1", name); err != nil {
		t.Fatalf("runtime delete: %v", err)
	}
	for _, object := range []string{name, staging} {
		if _, err := raw.GetInfo(ctx, object); !errors.Is(err, jetstream.ErrObjectNotFound) {
			t.Fatalf("runtime delete left %s: %v", object, err)
		}
	}
}
