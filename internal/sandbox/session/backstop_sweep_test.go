package session_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
	"github.com/laenenai/agent-runtime/internal/sandbox/session"
	"github.com/laenenai/agent-runtime/internal/telemetry"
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
	young := *s
	young.Now = time.Now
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

type failingBackstopJS struct {
	jetstream.JetStream
	store   jetstream.ObjectStore
	openErr error
}

func (f failingBackstopJS) ObjectStore(context.Context, string) (jetstream.ObjectStore, error) {
	if f.openErr != nil {
		return nil, f.openErr
	}
	return f.store, nil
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
	if _, err := js.CreateObjectStore(ctx, jetstream.ObjectStoreConfig{Bucket: "ws-tenantA"}); err != nil {
		t.Fatalf("create workspace: %v", err)
	}
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })
	errorsCounter := telemetry.NewBackstopSweepErrorsCounter(mp)

	cases := []struct {
		name string
		js   jetstream.JetStream
		want string
	}{
		{name: "open", js: failingBackstopJS{JetStream: js, openErr: errors.New("open failed")}, want: "open_bucket"},
		{name: "list", js: failingBackstopJS{JetStream: js, store: failingBackstopStore{listErr: errors.New("list failed")}}, want: "list_objects"},
		{name: "delete", js: failingBackstopJS{JetStream: js, store: failingBackstopStore{
			info:      &jetstream.ObjectInfo{Name: proto.BackstopArchiveKey("thr1", "claim1"), ModTime: time.Now().Add(-100 * time.Hour)},
			deleteErr: errors.New("delete failed"),
		}}, want: "delete_object"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := &session.BackstopSweeper{
				JS: tc.js, Leader: func() bool { return true }, MaxAge: time.Hour,
				MaxDeletes: 10, Errors: errorsCounter,
			}
			if n, err := s.Sweep(ctx); err != nil || n != 0 {
				t.Fatalf("Sweep = %d, %v; want 0, nil", n, err)
			}
		})
	}
	errorsCounter.Add(ctx, telemetry.BackstopSweepError("unbounded"))

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatalf("collect metrics: %v", err)
	}
	got := map[string]int64{}
	for _, sm := range rm.ScopeMetrics {
		for _, met := range sm.Metrics {
			if met.Name != "agentruntime.sandbox.backstop_sweep.errors" {
				continue
			}
			sum, ok := met.Data.(metricdata.Sum[int64])
			if !ok {
				t.Fatalf("error counter data = %T, want int64 sum", met.Data)
			}
			for _, p := range sum.DataPoints {
				reason, ok := p.Attributes.Value(attribute.Key("reason"))
				if !ok {
					t.Fatal("error counter has no reason label")
				}
				got[reason.AsString()] += p.Value
			}
		}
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
