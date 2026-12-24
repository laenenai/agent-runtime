package natsx_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// stagingFaultJS lets tests acknowledge an AddLink and then lose its response,
// and fail one body delete. Every other operation uses the real JetStream.
type stagingFaultJS struct {
	jetstream.JetStream
	store         *stagingFaultStore
	linkErr       bool
	linkBeforeErr bool
	manualLinkErr bool
}

type stagingFaultStore struct {
	jetstream.ObjectStore
	owner      *stagingFaultJS
	failDelete string
}

func (j *stagingFaultJS) CreateOrUpdateObjectStore(ctx context.Context, cfg jetstream.ObjectStoreConfig) (jetstream.ObjectStore, error) {
	store, err := j.JetStream.CreateOrUpdateObjectStore(ctx, cfg)
	if err != nil {
		return nil, err
	}
	j.store = &stagingFaultStore{ObjectStore: store, owner: j}
	return j.store, nil
}

func (j *stagingFaultJS) PublishMsg(ctx context.Context, msg *nats.Msg, opts ...jetstream.PublishOpt) (*jetstream.PubAck, error) {
	if j.manualLinkErr {
		var info jetstream.ObjectInfo
		if json.Unmarshal(msg.Data, &info) == nil && info.Opts != nil && info.Opts.Link != nil {
			j.manualLinkErr = false
			return nil, errors.New("injected unapplied manual link failure")
		}
	}
	return j.JetStream.PublishMsg(ctx, msg, opts...)
}

func (s *stagingFaultStore) AddLink(ctx context.Context, name string, obj *jetstream.ObjectInfo) (*jetstream.ObjectInfo, error) {
	if s.owner.linkBeforeErr {
		s.owner.linkBeforeErr = false
		return nil, errors.New("injected unapplied AddLink failure")
	}
	info, err := s.ObjectStore.AddLink(ctx, name, obj)
	if err == nil && s.owner.linkErr {
		s.owner.linkErr = false
		return nil, errors.New("injected lost AddLink acknowledgement")
	}
	return info, err
}

func (s *stagingFaultStore) Delete(ctx context.Context, name string) error {
	if s.failDelete == name {
		s.failDelete = ""
		return errors.New("injected body deletion failure")
	}
	return s.ObjectStore.Delete(ctx, name)
}

func retryWorkspace(ctx context.Context, t *testing.T, js *stagingFaultJS) (*natsx.SealedStore, *natsx.SealedStore, tenancy.Key) {
	return retryWorkspaceJS(ctx, t, js)
}

func retryWorkspaceJS(ctx context.Context, t *testing.T, js jetstream.JetStream) (*natsx.SealedStore, *natsx.SealedStore, tenancy.Key) {
	t.Helper()
	tk := tenancy.KeyFor("https://issuer.test", "retry")
	core, err := natsx.WorkspaceBucket(ctx, js, tk, testKeysContext(ctx, t))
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
	return core, node, tk
}

func TestFinalizeStagedReconcilesLostLinkAck(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	faults := &stagingFaultJS{JetStream: js}
	core, node, tk := retryWorkspace(ctx, t, faults)
	const name = "outputs/retry/object"
	info, err := node.Put(ctx, tk, "th1", name, strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	faults.linkErr = true
	if err := core.FinalizeStaged(ctx, tk, "th1", "claim1", info.Staged); err != nil {
		t.Fatalf("finalization did not reconcile the applied link: %v", err)
	}
	readRetryPayload(ctx, t, core, tk, name)
}

func TestDeleteStagedRetriesBodyAfterLinkDeletion(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	faults := &stagingFaultJS{JetStream: js}
	core, node, tk := retryWorkspace(ctx, t, faults)
	const name = "outputs/retry/object"
	info, err := node.Put(ctx, tk, "th1", name, strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	if err := core.FinalizeStaged(ctx, tk, "th1", "claim1", info.Staged); err != nil {
		t.Fatal(err)
	}
	faults.store.failDelete = info.Staged.Staging
	if err := core.Delete(ctx, tk, "th1", name); err == nil {
		t.Fatal("injected body deletion failure was not returned")
	}
	if err := core.Delete(ctx, tk, "th1", name); err != nil {
		t.Fatalf("delete retry: %v", err)
	}
	raw, err := js.ObjectStore(ctx, "ws-"+tk.String())
	if err != nil {
		t.Fatal(err)
	}
	for _, object := range []string{name, info.Staged.Staging} {
		if _, err := raw.GetInfo(ctx, object); !errors.Is(err, jetstream.ErrObjectNotFound) {
			t.Fatalf("delete retry left %s: %v", object, err)
		}
	}
}

func TestFinalizeStagedReplacesOrdinaryObject(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	faults := &stagingFaultJS{JetStream: js}
	core, node, tk := retryWorkspace(ctx, t, faults)
	const name = "outputs/retry/object"
	if _, err := core.Put(ctx, tk, "th1", name, strings.NewReader("legacy")); err != nil {
		t.Fatal(err)
	}
	info, err := node.Put(ctx, tk, "th1", name, strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	if err := core.FinalizeStaged(ctx, tk, "th1", "claim1", info.Staged); err != nil {
		t.Fatalf("replace ordinary object: %v", err)
	}
	readRetryPayload(ctx, t, core, tk, name)
}

func TestOverwriteStagedRetriesSupersededBodyCleanup(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	faults := &stagingFaultJS{JetStream: js}
	core, node, tk := retryWorkspace(ctx, t, faults)
	const name = "outputs/retry/object"
	first, err := node.Put(ctx, tk, "th1", name, strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	if err := core.FinalizeStaged(ctx, tk, "th1", "claim1", first.Staged); err != nil {
		t.Fatal(err)
	}
	second, err := node.Put(ctx, tk, "th1", name, strings.NewReader("replacement"))
	if err != nil {
		t.Fatal(err)
	}
	faults.store.failDelete = first.Staged.Staging
	if err := core.FinalizeStaged(ctx, tk, "th1", "claim1", second.Staged); err == nil {
		t.Fatal("superseded body deletion failure was not returned")
	}
	if err := core.FinalizeStaged(ctx, tk, "th1", "claim1", second.Staged); err != nil {
		t.Fatalf("overwrite retry: %v", err)
	}
	raw, err := js.ObjectStore(ctx, "ws-"+tk.String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.GetInfo(ctx, first.Staged.Staging); !errors.Is(err, jetstream.ErrObjectNotFound) {
		t.Fatalf("overwrite retry left superseded body: %v", err)
	}
}

func TestFinalizeStagedRetainsBodyAfterUnappliedLinkFailure(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	faults := &stagingFaultJS{JetStream: js}
	core, node, tk := retryWorkspace(ctx, t, faults)
	const name = "outputs/retry/object"
	info, err := node.Put(ctx, tk, "th1", name, strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	faults.linkBeforeErr = true
	if err := core.FinalizeStaged(ctx, tk, "th1", "claim1", info.Staged); err == nil {
		t.Fatal("unapplied AddLink failure was not returned")
	}
	if err := core.FinalizeStaged(ctx, tk, "th1", "claim1", info.Staged); err != nil {
		t.Fatalf("retry after unapplied AddLink failure: %v", err)
	}
	readRetryPayload(ctx, t, core, tk, name)
}

func TestFinalizeStagedRetainsLegacyAfterUnappliedLinkFailure(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	faults := &stagingFaultJS{JetStream: js}
	core, node, tk := retryWorkspace(ctx, t, faults)
	const name = "outputs/retry/object"
	if _, err := core.Put(ctx, tk, "th1", name, strings.NewReader("legacy")); err != nil {
		t.Fatal(err)
	}
	info, err := node.Put(ctx, tk, "th1", name, strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	faults.manualLinkErr = true
	if err := core.FinalizeStaged(ctx, tk, "th1", "claim1", info.Staged); err == nil {
		t.Fatal("unapplied manual link failure was not returned")
	}
	if _, err := core.Stat(ctx, tk, "th1", name); err != nil {
		t.Fatalf("unapplied manual link failure removed the legacy object: %v", err)
	}
	if err := core.FinalizeStaged(ctx, tk, "th1", "claim1", info.Staged); err != nil {
		t.Fatalf("legacy retry after unapplied link failure: %v", err)
	}
	readRetryPayload(ctx, t, core, tk, name)
}

func TestOverwriteStagedPurgesTombstonedBodyChunks(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	faults := &stagingFaultJS{JetStream: js}
	core, node, tk := retryWorkspace(ctx, t, faults)
	const name = "outputs/retry/object"
	first, err := node.Put(ctx, tk, "th1", name, strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	if err := core.FinalizeStaged(ctx, tk, "th1", "claim1", first.Staged); err != nil {
		t.Fatal(err)
	}
	raw, err := js.ObjectStore(ctx, "ws-"+tk.String())
	if err != nil {
		t.Fatal(err)
	}
	body, err := raw.GetInfo(ctx, first.Staged.Staging)
	if err != nil {
		t.Fatal(err)
	}
	tombstoneOnly(ctx, t, js, body)
	second, err := node.Put(ctx, tk, "th1", name, strings.NewReader("replacement"))
	if err != nil {
		t.Fatal(err)
	}
	if err := core.FinalizeStaged(ctx, tk, "th1", "claim1", second.Staged); err != nil {
		t.Fatal(err)
	}
	assertChunksGone(ctx, t, js, "ws-"+tk.String(), body.NUID)
}

func tombstoneOnly(ctx context.Context, t *testing.T, js jetstream.JetStream, info *jetstream.ObjectInfo) {
	t.Helper()
	info.Deleted = true
	info.Size, info.Chunks, info.Digest = 0, 0, ""
	info.ModTime = time.Time{}
	raw, err := json.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	msg := nats.NewMsg("$O." + info.Bucket + ".M." + base64.URLEncoding.EncodeToString([]byte(info.Name)))
	msg.Header.Set(jetstream.MsgRollup, jetstream.MsgRollupSubject)
	msg.Data = raw
	if _, err := js.PublishMsg(ctx, msg); err != nil {
		t.Fatal(err)
	}
}

func assertChunksGone(ctx context.Context, t *testing.T, js jetstream.JetStream, bucket, id string) {
	t.Helper()
	stream, err := js.Stream(ctx, "OBJ_"+bucket)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stream.GetLastMsgForSubject(ctx, "$O."+bucket+".C."+id); !errors.Is(err, jetstream.ErrMsgNotFound) {
		t.Fatalf("chunks remain for %s: %v", id, err)
	}
}

func readRetryPayload(ctx context.Context, t *testing.T, store *natsx.SealedStore, tk tenancy.Key, name string) {
	t.Helper()
	rc, err := store.Get(ctx, tk, "th1", name)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(rc)
	if err == nil {
		err = rc.Close()
	}
	if err != nil || string(got) != "payload" {
		t.Fatalf("read finalized object = %q, %v", got, err)
	}
}
