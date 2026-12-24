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

// stagingFaultJS lets tests acknowledge a workspace Put and then lose its
// response, reject a Put before applying it, and fail one object delete.
type stagingFaultJS struct {
	jetstream.JetStream
	store        *stagingFaultStore
	putErr       bool
	putBeforeErr bool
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
	faultStore := &stagingFaultStore{ObjectStore: store, owner: j}
	if len(cfg.Bucket) >= 3 && cfg.Bucket[:3] == "ws-" {
		j.store = faultStore
	}
	return faultStore, nil
}

func (s *stagingFaultStore) Put(ctx context.Context, meta jetstream.ObjectMeta, r io.Reader) (*jetstream.ObjectInfo, error) {
	if s.owner.putBeforeErr {
		s.owner.putBeforeErr = false
		return nil, errors.New("injected unapplied object Put failure")
	}
	info, err := s.ObjectStore.Put(ctx, meta, r)
	if err == nil && s.owner.putErr {
		s.owner.putErr = false
		return nil, errors.New("injected lost object Put acknowledgement")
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

type finalizeFenceFaultJS struct {
	jetstream.JetStream
	failDelete bool
}

type finalizeFenceFaultKV struct {
	jetstream.KeyValue
	owner *finalizeFenceFaultJS
}

func (j *finalizeFenceFaultJS) KeyValue(ctx context.Context, bucket string) (jetstream.KeyValue, error) {
	kv, err := j.JetStream.KeyValue(ctx, bucket)
	if err != nil {
		return nil, err
	}
	return &finalizeFenceFaultKV{KeyValue: kv, owner: j}, nil
}

func (k *finalizeFenceFaultKV) Delete(ctx context.Context, key string, opts ...jetstream.KVDeleteOpt) error {
	if k.owner.failDelete && strings.HasPrefix(key, "finalize.") {
		k.owner.failDelete = false
		return errors.New("injected finalize fence delete failure")
	}
	return k.KeyValue.Delete(ctx, key, opts...)
}

func TestFinalizeStagedRetriesCommittedFenceCleanup(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	faults := &finalizeFenceFaultJS{JetStream: js}
	core, node, tk := retryWorkspaceJS(ctx, t, faults)
	const name = "outputs/retry/committed"
	info, err := node.Put(ctx, tk, "th1", name, strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	faults.failDelete = true
	if err := core.FinalizeStaged(ctx, tk, "th1", "claim1", info.Staged); err == nil {
		t.Fatal("injected committed fence cleanup failure was not returned")
	}
	if err := core.FinalizeStaged(ctx, tk, "th1", "claim1", info.Staged); err != nil {
		t.Fatalf("committed finalization retry: %v", err)
	}
	readRetryPayload(ctx, t, core, tk, name)
}

func TestFinalizeStagedReconcilesLostPutAck(t *testing.T) {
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
	faults.putErr = true
	if err := core.FinalizeStaged(ctx, tk, "th1", "claim1", info.Staged); err != nil {
		t.Fatalf("finalization did not reconcile the applied link: %v", err)
	}
	readRetryPayload(ctx, t, core, tk, name)
}

func TestDeleteStagedRetriesOrdinaryObject(t *testing.T) {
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
	faults.store.failDelete = name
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

func TestOverwriteStagedRetriesUnappliedPut(t *testing.T) {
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
	faults.putBeforeErr = true
	if err := core.FinalizeStaged(ctx, tk, "th1", "claim1", second.Staged); err == nil {
		t.Fatal("unapplied replacement Put failure was not returned")
	}
	readRetryPayload(ctx, t, core, tk, name)
	if err := core.FinalizeStaged(ctx, tk, "th1", "claim1", second.Staged); err != nil {
		t.Fatalf("overwrite retry: %v", err)
	}
	readRetryValue(ctx, t, core, tk, name, "replacement")
}

func TestFinalizeStagedRetainsChunksAfterUnappliedPutFailure(t *testing.T) {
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
	faults.putBeforeErr = true
	if err := core.FinalizeStaged(ctx, tk, "th1", "claim1", info.Staged); err == nil {
		t.Fatal("unapplied AddLink failure was not returned")
	}
	if err := core.FinalizeStaged(ctx, tk, "th1", "claim1", info.Staged); err != nil {
		t.Fatalf("retry after unapplied AddLink failure: %v", err)
	}
	readRetryPayload(ctx, t, core, tk, name)
}

func TestFinalizeStagedRetainsOrdinaryObjectAfterUnappliedPutFailure(t *testing.T) {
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
	faults.putBeforeErr = true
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
	body, err := raw.GetInfo(ctx, name)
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
	readRetryValue(ctx, t, core, tk, name, "replacement")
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
	readRetryValue(ctx, t, store, tk, name, "payload")
}

func readRetryValue(ctx context.Context, t *testing.T, store *natsx.SealedStore, tk tenancy.Key, name, want string) {
	t.Helper()
	rc, err := store.Get(ctx, tk, "th1", name)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(rc)
	if err == nil {
		err = rc.Close()
	}
	if err != nil || string(got) != want {
		t.Fatalf("read finalized object = %q, %v; want %q", got, err, want)
	}
}
