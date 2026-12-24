package session_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
	"github.com/laenenai/agent-runtime/internal/sandbox/session"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

func backstopObjects(ctx context.Context, t *testing.T, store jetstream.ObjectStore) []string {
	t.Helper()
	infos, err := store.List(ctx)
	if err != nil && !errors.Is(err, jetstream.ErrNoObjectsFound) {
		t.Fatalf("List: %v", err)
	}
	var names []string
	for _, i := range infos {
		names = append(names, i.Name)
	}
	slices.Sort(names)
	return names
}

// TestBackstopSweep (R3 Task 16g, item 6): the lease holder deletes backstop
// archives (threads/<t>/backstop/<claim>.tar.gz) older than the maximum age
// from every tenant workspace bucket, at most MaxDeletes per pass. It never
// touches a younger archive, any other object (the workspace archive, an
// artifact), a bucket that is not a workspace, or anything at all on a
// replica that does not hold the lease.
func TestBackstopSweep(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	open := func(name string) jetstream.ObjectStore {
		s, err := js.CreateObjectStore(ctx, jetstream.ObjectStoreConfig{Bucket: name})
		if err != nil {
			t.Fatalf("create %s: %v", name, err)
		}
		return s
	}
	wsA, wsB, other := open("ws-tenantA"), open("ws-tenantB"), open("not-a-workspace")
	oldA1 := proto.BackstopArchiveKey("thr1", "claim1")
	oldA2 := proto.BackstopArchiveKey("thr2", "claim2")
	oldB := proto.BackstopArchiveKey("thr3", "claim3")
	keepA := []string{"threads/thr1/workspace.tar.gz", "threads/thr1/runs/r1/out/a.txt"}
	for _, n := range append([]string{oldA1, oldA2}, keepA...) {
		if _, err := wsA.PutString(ctx, n, "x"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := wsB.PutString(ctx, oldB, "x"); err != nil {
		t.Fatal(err)
	}
	if _, err := other.PutString(ctx, oldB, "x"); err != nil {
		t.Fatal(err)
	}

	const maxAge = 32 * time.Hour
	later := func() time.Time { return time.Now().Add(maxAge + time.Hour) }
	leader := true
	s := &session.BackstopSweeper{JS: js, Leader: func() bool { return leader }, MaxAge: maxAge, MaxDeletes: 1, Now: later}

	// Not the lease holder: nothing.
	leader = false
	if n, err := s.Sweep(ctx); err != nil || n != 0 {
		t.Fatalf("sweep off the lease = %d, %v; want 0", n, err)
	}
	// The lease holder, archives younger than the maximum age: nothing.
	leader = true
	young := &session.BackstopSweeper{JS: js, Leader: s.Leader, MaxAge: maxAge, MaxDeletes: 1, Now: time.Now}
	if n, err := young.Sweep(ctx); err != nil || n != 0 {
		t.Fatalf("sweep of young archives = %d, %v; want 0", n, err)
	}
	// Old archives: at most MaxDeletes per pass, then the rest.
	for pass := 1; pass <= 3; pass++ {
		if n, err := s.Sweep(ctx); err != nil || n != 1 {
			t.Fatalf("pass %d = %d, %v; want the bound, 1", pass, n, err)
		}
	}
	if n, err := s.Sweep(ctx); err != nil || n != 0 {
		t.Fatalf("fourth pass = %d, %v; want 0", n, err)
	}
	if got := backstopObjects(ctx, t, wsA); strings.Join(got, ",") != strings.Join(sortedCopy(keepA), ",") {
		t.Fatalf("tenant A objects = %v, want only %v", got, keepA)
	}
	if got := backstopObjects(ctx, t, wsB); len(got) != 0 {
		t.Fatalf("tenant B objects = %v, want none", got)
	}
	if got := backstopObjects(ctx, t, other); len(got) != 1 {
		t.Fatalf("a non-workspace bucket lost objects: %v", got)
	}
}

// TestBackstopSweepDeletesLinkedBody covers the write-once representation:
// removing a stale current pointer must also remove its immutable chunk body.
func TestBackstopSweepDeletesLinkedBody(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	store, err := js.CreateObjectStore(ctx, jetstream.ObjectStoreConfig{Bucket: "ws-tenantA"})
	if err != nil {
		t.Fatal(err)
	}
	body, err := store.PutString(ctx, "thr1/claim1/body1", "x")
	if err != nil {
		t.Fatal(err)
	}
	name := proto.BackstopArchiveKey("thr1", "claim1")
	if _, err := store.AddLink(ctx, name, body); err != nil {
		t.Fatal(err)
	}
	s := &session.BackstopSweeper{
		JS: js, Leader: func() bool { return true }, MaxAge: time.Hour,
		Now: func() time.Time { return time.Now().Add(2 * time.Hour) },
	}
	if n, err := s.Sweep(ctx); err != nil || n != 1 {
		t.Fatalf("Sweep = %d, %v; want 1, nil", n, err)
	}
	if got := backstopObjects(ctx, t, store); len(got) != 0 {
		t.Fatalf("linked backstop body remains: %v", got)
	}
}

// TestBackstopSweepRetriesLinkedBodyDelete covers a crash/prune split between
// pointer and body deletion. A tombstoned link retains the body name required
// by the next pass instead of hiding that body forever.
func TestBackstopSweepRetriesLinkedBodyDelete(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	store, err := js.CreateObjectStore(ctx, jetstream.ObjectStoreConfig{Bucket: "ws-tenantA"})
	if err != nil {
		t.Fatal(err)
	}
	body, err := store.PutString(ctx, "thr1/claim1/body1", "x")
	if err != nil {
		t.Fatal(err)
	}
	name := proto.BackstopArchiveKey("thr1", "claim1")
	if _, err := store.AddLink(ctx, name, body); err != nil {
		t.Fatal(err)
	}
	flaky := &failingBodyOnceStore{ObjectStore: store, name: body.Name}
	s := &session.BackstopSweeper{
		JS: failingBackstopJS{JetStream: js, store: flaky}, Leader: func() bool { return true }, MaxAge: time.Hour,
		Now: func() time.Time { return time.Now().Add(2 * time.Hour) },
	}
	if n, err := s.Sweep(ctx); err != nil || n != 0 {
		t.Fatalf("first Sweep = %d, %v; want body-delete failure", n, err)
	}
	flaky.fail = true
	if n, err := s.Sweep(ctx); err != nil || n != 1 {
		t.Fatalf("retry Sweep = %d, %v; want 1, nil", n, err)
	}
	if got := backstopObjects(ctx, t, store); len(got) != 0 {
		t.Fatalf("retry left linked backstop body: %v", got)
	}
}

// TestBackstopSweepPurgesTombstonedBodyChunks simulates a crash after its
// tombstone but before chunk purge. No metadata rewrite is needed to finish it.
func TestBackstopSweepPurgesTombstonedBodyChunks(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	store, err := js.CreateObjectStore(ctx, jetstream.ObjectStoreConfig{Bucket: "ws-tenantA"})
	if err != nil {
		t.Fatal(err)
	}
	name := proto.BackstopArchiveKey("thr1", "claim1")
	body, err := store.PutString(ctx, name, "x")
	if err != nil {
		t.Fatal(err)
	}
	body.Deleted = true
	body.Size, body.Chunks, body.Digest = 0, 0, ""
	body.ModTime = time.Time{}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	msg := nats.NewMsg("$O.ws-tenantA.M." + base64.URLEncoding.EncodeToString([]byte(name)))
	msg.Header.Set(jetstream.MsgRollup, jetstream.MsgRollupSubject)
	msg.Data = raw
	if _, err := js.PublishMsg(ctx, msg); err != nil {
		t.Fatal(err)
	}
	s := &session.BackstopSweeper{
		JS: js, Leader: func() bool { return true }, MaxAge: time.Hour,
		Now: func() time.Time { return time.Now().Add(2 * time.Hour) },
	}
	if n, err := s.Sweep(ctx); err != nil || n != 1 {
		t.Fatalf("Sweep = %d, %v; want 1, nil", n, err)
	}
	stream, err := js.Stream(ctx, "OBJ_ws-tenantA")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stream.GetLastMsgForSubject(ctx, "$O.ws-tenantA.C."+body.NUID); !errors.Is(err, jetstream.ErrMsgNotFound) {
		t.Fatalf("tombstoned body chunks remain: %v", err)
	}
}

type failingBodyOnceStore struct {
	jetstream.ObjectStore
	name string
	fail bool
}

func (f *failingBodyOnceStore) Delete(ctx context.Context, name string) error {
	if name == f.name && !f.fail {
		return errors.New("injected body deletion failure")
	}
	return f.ObjectStore.Delete(ctx, name)
}

func sortedCopy(in []string) []string {
	out := append([]string(nil), in...)
	slices.Sort(out)
	return out
}

// TestBackstopSweepCursor advances through the workspace buckets instead of
// restarting at the first MaxBuckets names on every pass.
func TestBackstopSweepCursor(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	stores := make([]jetstream.ObjectStore, 3)
	threads := []string{"thr1", "thr2", "thr3"}
	for i, bucket := range []string{"ws-tenantA", "ws-tenantB", "ws-tenantC"} {
		store, err := js.CreateObjectStore(ctx, jetstream.ObjectStoreConfig{Bucket: bucket})
		if err != nil {
			t.Fatalf("create %s: %v", bucket, err)
		}
		stores[i] = store
		name := proto.BackstopArchiveKey(threads[i], "claim")
		if _, err := store.PutString(ctx, name, "x"); err != nil {
			t.Fatalf("put backstop in %s: %v", bucket, err)
		}
	}
	const maxAge = 32 * time.Hour
	s := &session.BackstopSweeper{
		JS: js, Leader: func() bool { return true }, MaxAge: maxAge, MaxBuckets: 1,
		Now: func() time.Time { return time.Now().Add(maxAge + time.Hour) },
	}
	for pass := 1; pass <= 3; pass++ {
		if n, err := s.Sweep(ctx); err != nil || n != 1 {
			t.Fatalf("pass %d = %d, %v; want 1 from the next bucket", pass, n, err)
		}
	}
	for i, store := range stores {
		if got := backstopObjects(ctx, t, store); len(got) != 0 {
			t.Errorf("bucket %d still has backstop objects %v", i, got)
		}
	}
}

// TestBackstopSweepObjectBatchCursor resumes within a bucket, so ordinary
// objects ahead of the per-bucket batch bound cannot hide an archive forever.
func TestBackstopSweepObjectBatchCursor(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	store, err := js.CreateObjectStore(ctx, jetstream.ObjectStoreConfig{Bucket: "ws-tenantA"})
	if err != nil {
		t.Fatalf("create workspace: %v", err)
	}
	for _, name := range []string{"threads/thr1/workspace.tar.gz", "threads/thr1/runs/r1/out/a.txt"} {
		if _, err := store.PutString(ctx, name, "x"); err != nil {
			t.Fatalf("put ordinary object: %v", err)
		}
	}
	if _, err := store.PutString(ctx, proto.BackstopArchiveKey("thr2", "claim1"), "x"); err != nil {
		t.Fatalf("put backstop: %v", err)
	}
	const maxAge = 32 * time.Hour
	s := &session.BackstopSweeper{
		JS: js, Leader: func() bool { return true }, MaxAge: maxAge, MaxObjectsPerBucket: 2,
		Now: func() time.Time { return time.Now().Add(maxAge + time.Hour) },
	}
	if n, err := s.Sweep(ctx); err != nil || n != 0 {
		t.Fatalf("first bounded batch = %d, %v; want 0", n, err)
	}
	if n, err := s.Sweep(ctx); err != nil || n != 1 {
		t.Fatalf("second bounded batch = %d, %v; want the archive beyond the first batch", n, err)
	}
}

// TestBackstopSweepCursorIncludesUnprocessedBucket does not advance over a
// selected bucket that the delete ceiling prevented the pass from attempting.
func TestBackstopSweepCursorIncludesUnprocessedBucket(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	stores := make([]jetstream.ObjectStore, 4)
	for i, bucket := range []string{"ws-tenantA", "ws-tenantB", "ws-tenantC", "ws-tenantD"} {
		store, err := js.CreateObjectStore(ctx, jetstream.ObjectStoreConfig{Bucket: bucket})
		if err != nil {
			t.Fatalf("create %s: %v", bucket, err)
		}
		stores[i] = store
		name := proto.BackstopArchiveKey(fmt.Sprintf("thr%d", i+1), "claim")
		if _, err := store.PutString(ctx, name, "x"); err != nil {
			t.Fatalf("put backstop in %s: %v", bucket, err)
		}
	}
	const maxAge = 32 * time.Hour
	s := &session.BackstopSweeper{
		JS: js, Leader: func() bool { return true }, MaxAge: maxAge, MaxDeletes: 1, MaxBuckets: 2,
		Now: func() time.Time { return time.Now().Add(maxAge + time.Hour) },
	}
	for pass := 1; pass <= 6; pass++ {
		if n, err := s.Sweep(ctx); err != nil || n != 1 {
			t.Fatalf("pass %d = %d, %v; want one actually attempted bucket", pass, n, err)
		}
		// Replenishing the first bucket of each stale batch makes the old
		// pre-selected cursor starve B and D forever.
		busy := 0
		if pass%2 == 0 {
			busy = 2
		}
		name := proto.BackstopArchiveKey(fmt.Sprintf("thr%d", busy+1), fmt.Sprintf("retry%d", pass))
		if _, err := stores[busy].PutString(ctx, name, "x"); err != nil {
			t.Fatalf("replenish bucket %d: %v", busy, err)
		}
	}
	for _, i := range []int{1, 3} {
		if got := backstopObjects(ctx, t, stores[i]); len(got) != 0 {
			t.Errorf("bucket %d still has backstop objects %v", i, got)
		}
	}
}

// TestBackstopSweepCursorAdvancesAfterBoundedAttempt prevents one bucket with
// unfinished work from monopolizing later passes. Its intra-bucket cursor
// retains that work; the bucket cursor must nevertheless visit its peer next.
func TestBackstopSweepCursorAdvancesAfterBoundedAttempt(t *testing.T) {
	for _, tc := range []struct {
		name              string
		maxObjects        int
		maxDeletes        int
		firstPassDeletes  int
		prepareBusyBucket func(context.Context, *testing.T, jetstream.ObjectStore)
	}{
		{
			name: "delete ceiling", maxObjects: 10, maxDeletes: 1, firstPassDeletes: 1,
			prepareBusyBucket: func(ctx context.Context, t *testing.T, store jetstream.ObjectStore) {
				for _, thread := range []string{"thr1", "thr2"} {
					if _, err := store.PutString(ctx, proto.BackstopArchiveKey(thread, "claim"), "x"); err != nil {
						t.Fatalf("put busy backstop: %v", err)
					}
				}
			},
		},
		{
			name: "full object batch", maxObjects: 1, maxDeletes: 10, firstPassDeletes: 0,
			prepareBusyBucket: func(ctx context.Context, t *testing.T, store jetstream.ObjectStore) {
				if _, err := store.PutString(ctx, "threads/thr1/workspace.tar.gz", "x"); err != nil {
					t.Fatalf("put ordinary object: %v", err)
				}
				if _, err := store.PutString(ctx, proto.BackstopArchiveKey("thr2", "claim"), "x"); err != nil {
					t.Fatalf("put busy backstop: %v", err)
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			_, js := testenv.NATS(t)
			busy, err := js.CreateObjectStore(ctx, jetstream.ObjectStoreConfig{Bucket: "ws-tenantA"})
			if err != nil {
				t.Fatalf("create busy bucket: %v", err)
			}
			peer, err := js.CreateObjectStore(ctx, jetstream.ObjectStoreConfig{Bucket: "ws-tenantB"})
			if err != nil {
				t.Fatalf("create peer bucket: %v", err)
			}
			tc.prepareBusyBucket(ctx, t, busy)
			if _, err := peer.PutString(ctx, proto.BackstopArchiveKey("thr3", "claim"), "x"); err != nil {
				t.Fatalf("put peer backstop: %v", err)
			}
			const maxAge = 32 * time.Hour
			s := &session.BackstopSweeper{
				JS: js, Leader: func() bool { return true }, MaxAge: maxAge,
				MaxBuckets: 1, MaxObjectsPerBucket: tc.maxObjects, MaxDeletes: tc.maxDeletes,
				Now: func() time.Time { return time.Now().Add(maxAge + time.Hour) },
			}
			if n, err := s.Sweep(ctx); err != nil || n != tc.firstPassDeletes {
				t.Fatalf("first bounded attempt = %d, %v; want %d", n, err, tc.firstPassDeletes)
			}
			if n, err := s.Sweep(ctx); err != nil || n != 1 {
				t.Fatalf("peer's bounded attempt = %d, %v; want its one archive deleted", n, err)
			}
			if got := backstopObjects(ctx, t, peer); len(got) != 0 {
				t.Fatalf("busy bucket starved its peer: peer still has %v", got)
			}
		})
	}
}

type failingBackstopJS struct {
	jetstream.JetStream
	store             jetstream.ObjectStore
	openErr           error
	createConsumerErr error
}

func (f failingBackstopJS) ObjectStore(context.Context, string) (jetstream.ObjectStore, error) {
	if f.openErr != nil {
		return nil, f.openErr
	}
	return f.store, nil
}

func (f failingBackstopJS) Stream(ctx context.Context, name string) (jetstream.Stream, error) {
	stream, err := f.JetStream.Stream(ctx, name)
	if err != nil {
		return nil, err
	}
	return failingBackstopStream{Stream: stream, createErr: f.createConsumerErr}, nil
}

type failingBackstopStream struct {
	jetstream.Stream
	createErr error
}

func (f failingBackstopStream) CreateConsumer(ctx context.Context, cfg jetstream.ConsumerConfig) (jetstream.Consumer, error) {
	if f.createErr != nil {
		return nil, f.createErr
	}
	return f.Stream.CreateConsumer(ctx, cfg)
}

type failingBackstopStore struct {
	jetstream.ObjectStore
	info      *jetstream.ObjectInfo
	listErr   error
	deleteErr error
}

func (f failingBackstopStore) List(context.Context, ...jetstream.ListObjectsOpt) ([]*jetstream.ObjectInfo, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	if f.info == nil {
		return nil, jetstream.ErrNoObjectsFound
	}
	return []*jetstream.ObjectInfo{f.info}, nil
}

func (f failingBackstopStore) Delete(context.Context, string) error { return f.deleteErr }

// TestBackstopSweepErrorCounter counts every per-bucket failure with only a
// fixed operation label, never an error string, tenant or object name.
func TestBackstopSweepErrorCounter(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	workspace, err := js.CreateObjectStore(ctx, jetstream.ObjectStoreConfig{Bucket: "ws-tenantA"})
	if err != nil {
		t.Fatalf("create workspace: %v", err)
	}
	if _, err := workspace.PutString(ctx, proto.BackstopArchiveKey("thr1", "claim1"), "x"); err != nil {
		t.Fatalf("put backstop: %v", err)
	}
	collect, restore := telemetry.InstallTestMetricReader()
	t.Cleanup(restore)
	errorsCounter := telemetry.NewBackstopSweepErrorsCounter(nil)

	cases := []struct {
		name string
		js   jetstream.JetStream
		want string
	}{
		{name: "open", js: failingBackstopJS{JetStream: js, openErr: errors.New("open failed")}, want: "open_bucket"},
		{name: "list", js: failingBackstopJS{JetStream: js, store: workspace, createConsumerErr: errors.New("list failed")}, want: "list_objects"},
		{name: "delete", js: failingBackstopJS{JetStream: js, store: failingBackstopStore{
			ObjectStore: workspace, deleteErr: errors.New("delete failed"),
		}}, want: "delete_object"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := &session.BackstopSweeper{
				JS: tc.js, Leader: func() bool { return true }, MaxAge: time.Hour,
				MaxDeletes: 10, Errors: errorsCounter,
				Now: func() time.Time { return time.Now().Add(2 * time.Hour) },
			}
			if n, err := s.Sweep(ctx); err != nil || n != 0 {
				t.Fatalf("Sweep = %d, %v; want 0, nil", n, err)
			}
		})
	}
	errorsCounter.Add(ctx, telemetry.BackstopSweepError("unbounded"))

	got := map[string]int64{}
	for _, p := range collect() {
		if p.Name != "agentruntime.sandbox.backstop_sweep.errors" {
			continue
		}
		reason, ok := p.Labels["reason"]
		if !ok {
			t.Fatal("error counter has no reason label")
		}
		got[reason] += p.Value
	}
	for _, tc := range append(cases, struct {
		name string
		js   jetstream.JetStream
		want string
	}{name: "unknown reason", want: "other"}) {
		if got[tc.want] != 1 {
			t.Errorf("%s: metric reason %q = %d, want 1 (all: %v)", tc.name, tc.want, got[tc.want], got)
		}
	}
}

// TestBackstopMaxAge (R3 Task 16g): the default age is the sandbox maximum
// lifetime plus one day, and follows SANDBOX_MAX_LIFETIME.
func TestBackstopMaxAge(t *testing.T) {
	idle, maximum := session.Lifecycle()
	t.Cleanup(func() { session.SetLifecycle(idle, maximum) })
	session.SetLifecycle(0, 8*time.Hour)
	if got := session.BackstopMaxAge(); got != 32*time.Hour {
		t.Fatalf("BackstopMaxAge = %v, want 32h", got)
	}
	session.SetLifecycle(0, 2*time.Hour)
	if got := session.BackstopMaxAge(); got != 26*time.Hour {
		t.Fatalf("BackstopMaxAge = %v, want 26h", got)
	}
}

// TestIsBackstopArchive: only the backstop key shape, with valid ids.
func TestIsBackstopArchive(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]bool{
		proto.BackstopArchiveKey("thr1", "c1"): true,
		"threads/thr1/workspace.tar.gz":        false,
		"threads/thr1/backstop/c1.tar":         false,
		"threads/../backstop/c1.tar.gz":        false,
		"threads/thr1/backstop/c1/x.tar.gz":    false,
		"x/thr1/backstop/c1.tar.gz":            false,
	} {
		if got := session.IsBackstopArchive(name); got != want {
			t.Errorf("IsBackstopArchive(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestBackstopSweepPurgesOrphanStagingChunks(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	if _, err := js.CreateObjectStore(ctx, jetstream.ObjectStoreConfig{Bucket: "stage-tenantA"}); err != nil {
		t.Fatal(err)
	}
	const subject = "$O.stage-tenantA.C.orphanednuid12345678901"
	if _, err := js.Publish(ctx, subject, []byte("orphaned chunk")); err != nil {
		t.Fatal(err)
	}
	stream, err := js.Stream(ctx, "OBJ_stage-tenantA")
	if err != nil {
		t.Fatal(err)
	}
	young := &session.BackstopSweeper{
		JS: js, Leader: func() bool { return true }, StagingGracePeriod: time.Hour, Now: time.Now,
	}
	if n, err := young.Sweep(ctx); err != nil || n != 0 {
		t.Fatalf("young staging sweep = %d, %v; want 0, nil", n, err)
	}
	old := &session.BackstopSweeper{
		JS: js, Leader: func() bool { return true }, StagingGracePeriod: time.Hour,
		Now: func() time.Time { return time.Now().Add(2 * time.Hour) },
	}
	if n, err := old.Sweep(ctx); err != nil || n != 1 {
		t.Fatalf("orphan staging sweep = %d, %v; want 1, nil", n, err)
	}
	if _, err := stream.GetLastMsgForSubject(ctx, subject); !errors.Is(err, jetstream.ErrMsgNotFound) {
		t.Fatalf("orphan chunks remain: %v", err)
	}
}

func TestBackstopSweepSkipsInvalidChunkSubject(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	if _, err := js.CreateObjectStore(ctx, jetstream.ObjectStoreConfig{Bucket: "stage-tenantA"}); err != nil {
		t.Fatal(err)
	}
	const valid = "$O.stage-tenantA.C.orphanednuid12345678901"
	if _, err := js.Publish(ctx, valid, []byte("orphaned chunk")); err != nil {
		t.Fatal(err)
	}
	if _, err := js.Publish(ctx, "$O.stage-tenantA.C.bad.id", []byte("invalid subject")); err != nil {
		t.Fatal(err)
	}
	sweeper := &session.BackstopSweeper{
		JS: js, Leader: func() bool { return true }, StagingGracePeriod: time.Hour,
		Now: func() time.Time { return time.Now().Add(2 * time.Hour) },
	}
	if n, err := sweeper.Sweep(ctx); err != nil || n != 1 {
		t.Fatalf("invalid chunk subject blocked orphan collection = %d, %v; want 1, nil", n, err)
	}
	stream, err := js.Stream(ctx, "OBJ_stage-tenantA")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stream.GetLastMsgForSubject(ctx, valid); !errors.Is(err, jetstream.ErrMsgNotFound) {
		t.Fatalf("valid orphan chunks remain: %v", err)
	}
}

func TestBackstopSweepInvalidChunkSubjectDoesNotPinPage(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	if _, err := js.CreateObjectStore(ctx, jetstream.ObjectStoreConfig{Bucket: "stage-tenantA"}); err != nil {
		t.Fatal(err)
	}
	if _, err := js.Publish(ctx, "$O.stage-tenantA.C.bad.id", []byte("invalid subject")); err != nil {
		t.Fatal(err)
	}
	const valid = "$O.stage-tenantA.C.orphanednuid12345678901"
	if _, err := js.Publish(ctx, valid, []byte("orphaned chunk")); err != nil {
		t.Fatal(err)
	}
	sweeper := &session.BackstopSweeper{
		JS: js, Leader: func() bool { return true }, MaxObjectsPerBucket: 1, StagingGracePeriod: time.Hour,
		Now: func() time.Time { return time.Now().Add(2 * time.Hour) },
	}
	deleted := 0
	for range 3 {
		n, err := sweeper.Sweep(ctx)
		if err != nil {
			t.Fatal(err)
		}
		deleted += n
	}
	if deleted != 1 {
		t.Fatalf("full invalid-subject page prevented cursor progress: deleted = %d, want 1", deleted)
	}
	stream, err := js.Stream(ctx, "OBJ_stage-tenantA")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stream.GetLastMsgForSubject(ctx, valid); !errors.Is(err, jetstream.ErrMsgNotFound) {
		t.Fatalf("valid orphan chunks remain after invalid page: %v", err)
	}
}

func TestBackstopSweepStagingUsesClaimLiveness(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	_, node, tenant := stagingSweepWorkspace(ctx, t, js)
	start := time.Now()
	if err := natsx.BeginStagingClaim(ctx, js, tenant, "session1", "th1", "claim1", start); err != nil {
		t.Fatal(err)
	}
	staged, err := node.Put(ctx, tenant, "th1", "outputs/slow", strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	newSweeper := func(now time.Time) *session.BackstopSweeper {
		return &session.BackstopSweeper{JS: js, Leader: func() bool { return true }, Now: func() time.Time { return now }}
	}
	if n, err := newSweeper(start.Add(2 * time.Hour)).Sweep(ctx); err != nil || n != 0 {
		t.Fatalf("live claim's old partial upload was swept: n=%d err=%v", n, err)
	}
	ended := start.Add(2 * time.Hour)
	if err := natsx.EndStagingClaim(ctx, js, tenant, "th1", "claim1", ended); err != nil {
		t.Fatal(err)
	}
	if n, err := newSweeper(ended.Add(15*time.Minute - time.Nanosecond)).Sweep(ctx); err != nil || n != 0 {
		t.Fatalf("ended claim was swept inside grace: n=%d err=%v", n, err)
	}
	if n, err := newSweeper(ended.Add(15 * time.Minute)).Sweep(ctx); err != nil || n != 1 {
		t.Fatalf("ended claim survived post-end grace: n=%d err=%v", n, err)
	}
	stream, err := js.Stream(ctx, "OBJ_stage-"+tenant.String())
	if err != nil {
		t.Fatal(err)
	}
	id := strings.Split(staged.Staged.Staging, "/")[2]
	if _, err := stream.GetLastMsgForSubject(ctx, "$O.stage-"+tenant.String()+".C."+id); !errors.Is(err, jetstream.ErrMsgNotFound) {
		t.Fatalf("ended staging chunks remain after grace: %v", err)
	}
}

func TestBackstopSweepPurgesAfterStaleNodeGrace(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	_, node, tenant := stagingSweepWorkspace(ctx, t, js)
	start := time.Now()
	if err := natsx.BeginStagingClaim(ctx, js, tenant, "session1", "th1", "claim1", start); err != nil {
		t.Fatal(err)
	}
	if err := natsx.BindStagingClaimNode(ctx, js, tenant, "th1", "claim1", "node-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := node.Put(ctx, tenant, "th1", "outputs/slow", strings.NewReader("payload")); err != nil {
		t.Fatal(err)
	}
	kv, err := js.KeyValue(ctx, natsx.KVSandboxNodes)
	if err != nil {
		t.Fatal(err)
	}
	heartbeat := []byte(`{"node":"node-a","capacity":1,"active":1,"sandboxes":[{"id":"session1","last_activity":"` + start.Format(time.RFC3339Nano) + `","expires_at":"` + start.Add(time.Hour).Format(time.RFC3339Nano) + `"}]}`)
	if _, err := kv.Put(ctx, "node-a", heartbeat); err != nil {
		t.Fatal(err)
	}
	heartbeatEntry, err := kv.Get(ctx, "node-a")
	if err != nil {
		t.Fatal(err)
	}
	heartbeatAt := heartbeatEntry.Created()
	early := &session.BackstopSweeper{JS: js, Leader: func() bool { return true }, Now: func() time.Time {
		return heartbeatAt.Add(30*time.Second + 15*time.Minute - time.Nanosecond)
	}}
	if n, err := early.Sweep(ctx); err != nil || n != 0 {
		t.Fatalf("stale node swept inside grace: n=%d err=%v", n, err)
	}
	late := &session.BackstopSweeper{JS: js, Leader: func() bool { return true }, Now: func() time.Time {
		return heartbeatAt.Add(30*time.Second + 15*time.Minute)
	}}
	if n, err := late.Sweep(ctx); err != nil || n != 1 {
		t.Fatalf("stale node survived dead-bound plus grace: n=%d err=%v", n, err)
	}
}

// TestBackstopSweepCountsStagingCeilingSweeps proves the staging ceiling
// counter increments only for chunk sets the sweep retired because their
// still-live claim passed the absolute lifetime ceiling: not for an ended
// claim's ordinary grace retirement, not for a live claim under the ceiling,
// and not again for a set already swept. Its only label is the fixed reason,
// never a tenant, thread or claim id.
func TestBackstopSweepCountsStagingCeilingSweeps(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	core, node, tenant := stagingSweepWorkspace(ctx, t, js)
	dek, wrapped, err := core.ThreadKey(ctx, "th1")
	if err != nil {
		t.Fatal(err)
	}
	ended, err := node.WithSessionKey("th1", "claim2", dek, wrapped)
	if err != nil {
		t.Fatal(err)
	}
	live, err := node.WithSessionKey("th1", "claim3", dek, wrapped)
	if err != nil {
		t.Fatal(err)
	}
	// The ceiling claim began far in the past, but its node still heartbeats,
	// so only the absolute lifetime bound can make it retirable.
	past := time.Now().Add(-9 * time.Hour)
	if err := natsx.BeginStagingClaim(ctx, js, tenant, "session1", "th1", "claim1", past); err != nil {
		t.Fatal(err)
	}
	if err := natsx.BindStagingClaimNode(ctx, js, tenant, "th1", "claim1", "node-a"); err != nil {
		t.Fatal(err)
	}
	if err := natsx.BeginStagingClaim(ctx, js, tenant, "session2", "th1", "claim2", past); err != nil {
		t.Fatal(err)
	}
	if err := natsx.EndStagingClaim(ctx, js, tenant, "th1", "claim2", past); err != nil {
		t.Fatal(err)
	}
	if err := natsx.BeginStagingClaim(ctx, js, tenant, "session3", "th1", "claim3", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := natsx.BindStagingClaimNode(ctx, js, tenant, "th1", "claim3", "node-b"); err != nil {
		t.Fatal(err)
	}
	kv, err := js.KeyValue(ctx, natsx.KVSandboxNodes)
	if err != nil {
		t.Fatal(err)
	}
	for _, hb := range []struct{ nodeID, sessionID string }{
		{"node-a", "session1"}, {"node-b", "session3"},
	} {
		now := time.Now()
		body := []byte(`{"node":"` + hb.nodeID + `","capacity":1,"active":1,"sandboxes":[{"id":"` + hb.sessionID +
			`","last_activity":"` + now.Format(time.RFC3339Nano) + `","expires_at":"` + now.Add(time.Hour).Format(time.RFC3339Nano) + `"}]}`)
		if _, err := kv.Put(ctx, hb.nodeID, body); err != nil {
			t.Fatal(err)
		}
	}
	var stagedIDs []string
	for _, set := range []struct {
		view *natsx.SealedStore
		name string
	}{
		{node, "outputs/ceiling"}, {ended, "outputs/ended"}, {live, "outputs/live"},
	} {
		info, err := set.view.Put(ctx, tenant, "th1", set.name, strings.NewReader("payload"))
		if err != nil {
			t.Fatal(err)
		}
		stagedIDs = append(stagedIDs, strings.Split(info.Staged.Staging, "/")[2])
	}
	reader, restore := telemetry.InstallTestMetricReader()
	t.Cleanup(restore)
	sweeper := &session.BackstopSweeper{
		JS: js, Leader: func() bool { return true },
		StagingCeilingSwept: telemetry.NewStagingCeilingSweptCounter(nil),
	}
	if n, err := sweeper.Sweep(ctx); err != nil || n != 2 {
		t.Fatalf("ceiling sweep = %d, %v; want the ceiling set and the ended set", n, err)
	}
	found, value, labels := ceilingSweptPoint(reader)
	if !found || value != 1 {
		t.Fatalf("ceiling-swept counter after the pass = %d (found %v), want 1", value, found)
	}
	if len(labels) != 1 || labels["reason"] != "claim_lifetime" {
		t.Fatalf("ceiling-swept labels = %v, want only reason=claim_lifetime", labels)
	}
	if n, err := sweeper.Sweep(ctx); err != nil || n != 0 {
		t.Fatalf("second pass = %d, %v; want nothing left to sweep", n, err)
	}
	if _, value, _ := ceilingSweptPoint(reader); value != 1 {
		t.Fatalf("second pass counted a swept set again: counter = %d, want 1", value)
	}
	stream, err := js.Stream(ctx, "OBJ_stage-"+tenant.String())
	if err != nil {
		t.Fatal(err)
	}
	subject := "$O.stage-" + tenant.String() + ".C."
	for i, id := range stagedIDs {
		_, err := stream.GetLastMsgForSubject(ctx, subject+id)
		if i < 2 && !errors.Is(err, jetstream.ErrMsgNotFound) {
			t.Fatalf("swept chunk set %d remains: %v", i, err)
		}
		if i == 2 && err != nil {
			t.Fatalf("live claim's chunk set was swept: %v", err)
		}
	}
}

// ceilingSweptPoint reads the counter's cumulative value and its label set.
func ceilingSweptPoint(collect func() []telemetry.TestMetricPoint) (found bool, value int64, labels map[string]string) {
	for _, point := range collect() {
		if point.Name == "agentruntime.sandbox.staging.ceiling_swept" {
			return true, point.Value, point.Labels
		}
	}
	return false, 0, nil
}

func TestBackstopSweepSkipsMalformedNodeHeartbeat(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	_, node, tenant := stagingSweepWorkspace(ctx, t, js)
	start := time.Now()
	if err := natsx.BeginStagingClaim(ctx, js, tenant, "session1", "th1", "claim1", start); err != nil {
		t.Fatal(err)
	}
	if err := natsx.BindStagingClaimNode(ctx, js, tenant, "th1", "claim1", "node-a"); err != nil {
		t.Fatal(err)
	}
	staged, err := node.Put(ctx, tenant, "th1", "outputs/stale", strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	kv, err := js.KeyValue(ctx, natsx.KVSandboxNodes)
	if err != nil {
		t.Fatal(err)
	}
	heartbeat := []byte(`{"node":"node-a","capacity":1,"active":1,"sandboxes":[{"id":"session1","last_activity":"` + start.Format(time.RFC3339Nano) + `","expires_at":"` + start.Add(time.Hour).Format(time.RFC3339Nano) + `"}]}`)
	if _, err := kv.Put(ctx, "node-a", heartbeat); err != nil {
		t.Fatal(err)
	}
	heartbeatEntry, err := kv.Get(ctx, "node-a")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kv.Put(ctx, "node-b", []byte("not-json")); err != nil {
		t.Fatal(err)
	}
	sweeper := &session.BackstopSweeper{JS: js, Leader: func() bool { return true }, Now: func() time.Time {
		return heartbeatEntry.Created().Add(30*time.Second + 15*time.Minute)
	}}
	if n, err := sweeper.Sweep(ctx); err != nil || n != 1 {
		t.Fatalf("malformed unrelated heartbeat blocked stale staging collection = %d, %v; want 1, nil", n, err)
	}
	stream, err := js.Stream(ctx, "OBJ_stage-"+tenant.String())
	if err != nil {
		t.Fatal(err)
	}
	id := strings.Split(staged.Staged.Staging, "/")[2]
	if _, err := stream.GetLastMsgForSubject(ctx, "$O.stage-"+tenant.String()+".C."+id); !errors.Is(err, jetstream.ErrMsgNotFound) {
		t.Fatalf("stale staging chunks remain: %v", err)
	}
}

func TestBackstopSweepCollectsOnlyEndedStaging(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	core, node, tenant := stagingSweepWorkspace(ctx, t, js)
	start := time.Now()
	if err := natsx.BeginStagingClaim(ctx, js, tenant, "session1", "th1", "claim1", start); err != nil {
		t.Fatal(err)
	}
	live, err := node.Put(ctx, tenant, "th1", "outputs/live", strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	if err := core.FinalizeStaged(ctx, tenant, "th1", "claim1", live.Staged); err != nil {
		t.Fatal(err)
	}
	orphan, err := node.Put(ctx, tenant, "th1", "outputs/orphan", strings.NewReader("orphaned chunk"))
	if err != nil {
		t.Fatal(err)
	}
	if err := natsx.EndStagingClaim(ctx, js, tenant, "th1", "claim1", start); err != nil {
		t.Fatal(err)
	}
	sweeper := &session.BackstopSweeper{
		JS: js, Leader: func() bool { return true }, StagingMaxObjects: 1,
		Now: func() time.Time { return start.Add(2 * time.Hour) },
	}
	if n, err := sweeper.Sweep(ctx); err != nil || n != 1 {
		t.Fatalf("ended staging sweep = %d, %v; want one unpublished set", n, err)
	}
	readSweepPayload(ctx, t, core, tenant, "outputs/live")
	stream, err := js.Stream(ctx, "OBJ_stage-"+tenant.String())
	if err != nil {
		t.Fatal(err)
	}
	id := strings.Split(orphan.Staged.Staging, "/")[2]
	if _, err := stream.GetLastMsgForSubject(ctx, "$O.stage-"+tenant.String()+".C."+id); !errors.Is(err, jetstream.ErrMsgNotFound) {
		t.Fatalf("ended staging chunks remain: %v", err)
	}
}

func stagingSweepWorkspace(ctx context.Context, t *testing.T, js jetstream.JetStream) (*natsx.SealedStore, *natsx.SealedStore, tenancy.Key) {
	t.Helper()
	tenant := tenancy.KeyFor("https://issuer.test", "sweep-staging")
	core, err := natsx.WorkspaceBucket(ctx, js, tenant, testenv.KeysContext(ctx, t))
	if err != nil {
		t.Fatal(err)
	}
	dek, wrapped, err := core.ThreadKey(ctx, "th1")
	if err != nil {
		t.Fatal(err)
	}
	base, err := natsx.WorkspaceBucket(ctx, js, tenant, nil)
	if err != nil {
		t.Fatal(err)
	}
	node, err := base.WithSessionKey("th1", "claim1", dek, wrapped)
	if err != nil {
		t.Fatal(err)
	}
	return core, node, tenant
}

func readSweepPayload(ctx context.Context, t *testing.T, core *natsx.SealedStore, tenant tenancy.Key, name string) {
	t.Helper()
	r, err := core.Get(ctx, tenant, "th1", name)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(r)
	if err == nil {
		err = r.Close()
	}
	if err != nil || string(body) != "payload" {
		t.Fatalf("read finalized object = %q, %v", body, err)
	}
}

// Staging tests below use the same claim lifecycle as production.
func TestBackstopSweepFinalizeRaceCannotPurgeLiveChunks(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	core, node, tenant := stagingSweepWorkspace(ctx, t, js)
	const name = "outputs/race"
	staged, err := node.Put(ctx, tenant, "th1", name, strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	sweeper := &session.BackstopSweeper{
		JS: js, Leader: func() bool { return true }, StagingGracePeriod: time.Hour,
		Now: func() time.Time { return time.Now().Add(2 * time.Hour) },
	}
	var once sync.Once
	session.SetBeforeStagingRetireForTest(sweeper, func() {
		once.Do(func() {
			if err := core.FinalizeStaged(ctx, tenant, "th1", "claim1", staged.Staged); err != nil {
				t.Fatalf("finalize during sweep: %v", err)
			}
		})
	})
	if _, err := sweeper.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	readSweepPayload(ctx, t, core, tenant, name)
}

func TestBackstopSweepUsageOverflowDoesNotPreventCollection(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	core, node, tenant := stagingSweepWorkspace(ctx, t, js)
	start := time.Now()
	if err := natsx.BeginStagingClaim(ctx, js, tenant, "session1", "th1", "claim1", start); err != nil {
		t.Fatal(err)
	}
	first, err := node.Put(ctx, tenant, "th1", "outputs/live", strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	if err := core.FinalizeStaged(ctx, tenant, "th1", "claim1", first.Staged); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, name := range []string{"outputs/orphan-one", "outputs/orphan-two"} {
		staged, err := node.Put(ctx, tenant, "th1", name, strings.NewReader("payload"))
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, strings.Split(staged.Staged.Staging, "/")[2])
	}
	if err := natsx.EndStagingClaim(ctx, js, tenant, "th1", "claim1", start); err != nil {
		t.Fatal(err)
	}
	sweeper := &session.BackstopSweeper{
		JS: js, Leader: func() bool { return true }, StagingMaxObjects: 1,
		Now: func() time.Time { return start.Add(2 * time.Hour) },
	}
	if n, err := sweeper.Sweep(ctx); err != nil || n != 2 {
		t.Fatalf("over-limit usage blocked collection = %d, %v; want both ended sets", n, err)
	}
	readSweepPayload(ctx, t, core, tenant, "outputs/live")
	stream, err := js.Stream(ctx, "OBJ_stage-"+tenant.String())
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		if _, err := stream.GetLastMsgForSubject(ctx, "$O.stage-"+tenant.String()+".C."+id); !errors.Is(err, jetstream.ErrMsgNotFound) {
			t.Fatalf("ended staging chunks remain: %v", err)
		}
	}
}

func TestBackstopSweepUnknownSessionTagsUseAgeNotSharedQuota(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	if _, err := js.CreateObjectStore(ctx, jetstream.ObjectStoreConfig{Bucket: "stage-tenantA"}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{
		"0123456789abcdef_0123456789ABCDEFGHJKMN",
		"fedcba9876543210_0123456789ABCDEFGHJKMR",
	} {
		if _, err := js.Publish(ctx, "$O.stage-tenantA.C."+id, []byte("orphan")); err != nil {
			t.Fatal(err)
		}
	}
	sweeper := &session.BackstopSweeper{
		JS: js, Leader: func() bool { return true }, StagingMaxObjects: 1,
		StagingGracePeriod: 24 * time.Hour, Now: time.Now,
	}
	if n, err := sweeper.Sweep(ctx); err != nil || n != 0 {
		t.Fatalf("young independent first-use claims = %d, %v; want no shared-quota purge", n, err)
	}
	old := &session.BackstopSweeper{
		JS: js, Leader: func() bool { return true }, StagingMaxObjects: 1,
		StagingGracePeriod: time.Hour, Now: func() time.Time { return time.Now().Add(2 * time.Hour) },
	}
	if n, err := old.Sweep(ctx); err != nil || n != 2 {
		t.Fatalf("aged unknown-tag sweep = %d, %v; want both orphans retired by age", n, err)
	}
}

func TestBackstopSweepKnownTagDoesNotAuthenticateFreshIDs(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	core, node, tenant := stagingSweepWorkspace(ctx, t, js)
	live, err := node.Put(ctx, tenant, "th1", "outputs/live", strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	if err := core.FinalizeStaged(ctx, tenant, "th1", "claim1", live.Staged); err != nil {
		t.Fatal(err)
	}
	victim, err := node.Put(ctx, tenant, "th1", "outputs/victim", strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	victimID := strings.Split(victim.Staged.Staging, "/")[2]
	tag, ok := natsx.StagingSessionKey(victimID)
	if !ok {
		t.Fatal("missing tagged staging ID")
	}
	forgedID := tag + "_0123456789ABCDEFGHJKMR"
	bucket := "stage-" + tenant.String()
	if _, err := js.Publish(ctx, "$O."+bucket+".C."+forgedID, []byte("forged orphan")); err != nil {
		t.Fatal(err)
	}
	sweeper := &session.BackstopSweeper{
		JS: js, Leader: func() bool { return true }, StagingMaxObjects: 1,
		StagingGracePeriod: 24 * time.Hour, Now: time.Now,
	}
	if n, err := sweeper.Sweep(ctx); err != nil || n != 0 {
		t.Fatalf("forged known-tag ID caused immediate quota purge = %d, %v", n, err)
	}
	if err := core.FinalizeStaged(ctx, tenant, "th1", "claim1", victim.Staged); err != nil {
		t.Fatalf("forged known-tag ID consumed victim reservation: %v", err)
	}
	readSweepPayload(ctx, t, core, tenant, "outputs/victim")
	old := &session.BackstopSweeper{
		JS: js, Leader: func() bool { return true }, StagingMaxObjects: 1,
		StagingGracePeriod: time.Hour, Now: func() time.Time { return time.Now().Add(2 * time.Hour) },
	}
	if n, err := old.Sweep(ctx); err != nil || n != 1 {
		t.Fatalf("aged forged ID sweep = %d, %v; want only the forged orphan retired", n, err)
	}
	readSweepPayload(ctx, t, core, tenant, "outputs/victim")
}

func TestBackstopSweepPaginatesPastLiveChunks(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	_, node, tenant := stagingSweepWorkspace(ctx, t, js)
	start := time.Now()
	if err := natsx.BeginStagingClaim(ctx, js, tenant, "session1", "th1", "claim1", start); err != nil {
		t.Fatal(err)
	}
	if _, err := node.Put(ctx, tenant, "th1", "outputs/live", strings.NewReader("payload")); err != nil {
		t.Fatal(err)
	}
	orphan := "$O.stage-" + tenant.String() + ".C.orphanednuid12345678901"
	if _, err := js.Publish(ctx, orphan, []byte("orphan")); err != nil {
		t.Fatal(err)
	}
	sweeper := &session.BackstopSweeper{
		JS: js, Leader: func() bool { return true }, MaxObjectsPerBucket: 1,
		StagingGracePeriod: time.Hour, Now: func() time.Time { return time.Now().Add(2 * time.Hour) },
	}
	stream, err := js.Stream(ctx, "OBJ_stage-"+tenant.String())
	if err != nil {
		t.Fatal(err)
	}
	for pass := 0; pass < 10; pass++ {
		n, err := sweeper.Sweep(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_, lookupErr := stream.GetLastMsgForSubject(ctx, orphan)
		t.Logf("pass %d deleted=%d lookup=%v", pass, n, lookupErr)
		if errors.Is(lookupErr, jetstream.ErrMsgNotFound) {
			return
		}
	}
	t.Fatalf("orphan behind a full referenced page was never swept: %#v", sweeper)
}

type purgeFaultJS struct {
	jetstream.JetStream
	stream             *purgeFaultStream
	failFinalizeDelete bool
	afterPurge         func()
}

func (j *purgeFaultJS) KeyValue(ctx context.Context, bucket string) (jetstream.KeyValue, error) {
	kv, err := j.JetStream.KeyValue(ctx, bucket)
	if err != nil {
		return nil, err
	}
	return &purgeFaultKV{KeyValue: kv, owner: j}, nil
}

type purgeFaultKV struct {
	jetstream.KeyValue
	owner *purgeFaultJS
}

func (k *purgeFaultKV) Delete(ctx context.Context, key string, opts ...jetstream.KVDeleteOpt) error {
	if k.owner.failFinalizeDelete && strings.HasPrefix(key, "finalize.") {
		k.owner.failFinalizeDelete = false
		return errors.New("injected post-purge fence deletion failure")
	}
	return k.KeyValue.Delete(ctx, key, opts...)
}

func (j *purgeFaultJS) Stream(ctx context.Context, name string) (jetstream.Stream, error) {
	stream, err := j.JetStream.Stream(ctx, name)
	if err != nil {
		return nil, err
	}
	if j.stream == nil {
		j.stream = &purgeFaultStream{Stream: stream}
	}
	j.stream.Stream = stream
	j.stream.afterPurge = j.afterPurge
	return j.stream, nil
}

type purgeFaultStream struct {
	jetstream.Stream
	fail       bool
	calls      int
	afterPurge func()
}

func (s *purgeFaultStream) Purge(ctx context.Context, opts ...jetstream.StreamPurgeOpt) error {
	s.calls++
	if s.fail {
		s.fail = false
		return errors.New("injected staging purge failure")
	}
	err := s.Stream.Purge(ctx, opts...)
	if err == nil && s.afterPurge != nil {
		s.afterPurge()
	}
	return err
}

func TestBackstopSweepReleasesUsageAfterPostPurgeFenceFailure(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	if _, err := js.CreateObjectStore(ctx, jetstream.ObjectStoreConfig{Bucket: "stage-tenantA"}); err != nil {
		t.Fatal(err)
	}
	if _, err := js.Publish(ctx, "$O.stage-tenantA.C.orphanednuid12345678901", []byte("orphan")); err != nil {
		t.Fatal(err)
	}
	faults := &purgeFaultJS{JetStream: js, failFinalizeDelete: true}
	sweeper := &session.BackstopSweeper{
		JS: faults, Leader: func() bool { return true }, StagingGracePeriod: time.Hour,
		Now: func() time.Time { return time.Now().Add(2 * time.Hour) },
	}
	if n, err := sweeper.Sweep(ctx); err != nil || n != 1 {
		t.Fatalf("post-purge fence failure = %d, %v; want chunks deleted and usage released", n, err)
	}
	limits := natsx.StagingLimits{MaxBytes: 1024, MaxObjects: 1, GracePeriod: time.Hour}
	_, over, err := natsx.RegisterStagingOrphan(ctx, js, "stage-tenantA", "neworphannuid123456789012", 10, limits)
	if err != nil || over {
		t.Fatalf("purged ID left phantom quota: over=%v err=%v", over, err)
	}
}

func TestBackstopSweepRetriesFailedStagingPurge(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	if _, err := js.CreateObjectStore(ctx, jetstream.ObjectStoreConfig{Bucket: "stage-tenantA"}); err != nil {
		t.Fatal(err)
	}
	const subject = "$O.stage-tenantA.C.orphanednuid12345678901"
	const payload = "payload-that-must-not-be-logged"
	if _, err := js.Publish(ctx, subject, []byte(payload)); err != nil {
		t.Fatal(err)
	}
	faults := &purgeFaultJS{JetStream: js}
	now := func() time.Time { return time.Now().Add(2 * time.Hour) }
	sweeper := &session.BackstopSweeper{
		JS: faults, Leader: func() bool { return true }, StagingGracePeriod: time.Hour, Now: now,
	}
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	faults.stream = &purgeFaultStream{fail: true}
	if n, err := sweeper.Sweep(ctx); err != nil || n != 0 {
		t.Fatalf("failed purge = %d, %v; want 0, nil", n, err)
	}
	if n, err := sweeper.Sweep(ctx); err != nil || n != 1 {
		t.Fatalf("retry purge = %d, %v; want 1, nil", n, err)
	}
	if faults.stream.calls != 2 {
		t.Fatalf("purge calls = %d, want failure plus retry", faults.stream.calls)
	}
	if !strings.Contains(logs.String(), "staging chunk purge failed") || !strings.Contains(logs.String(), "level=WARN") {
		t.Fatalf("purge failure was not reported at WARN: %s", logs.String())
	}
	if strings.Contains(logs.String(), payload) {
		t.Fatalf("purge log contains chunk payload: %s", logs.String())
	}
}
