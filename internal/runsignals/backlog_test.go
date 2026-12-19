package runsignals_test

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/runsignals"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

func openBacklog(t *testing.T) (*runsignals.BacklogStore, context.Context) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	_, js := testenv.NATS(t)
	b, err := runsignals.OpenBacklog(ctx, js)
	if err != nil {
		t.Fatalf("OpenBacklog: %v", err)
	}
	return b, ctx
}

func queue(seqs ...uint64) []runsignals.Queued {
	out := make([]runsignals.Queued, 0, len(seqs))
	for _, s := range seqs {
		out = append(out, runsignals.Queued{Kind: runsignals.KindRunStopped, Seq: s})
	}
	return out
}

func counts(ctx context.Context, t *testing.T, b *runsignals.BacklogStore) map[string]int {
	t.Helper()
	entries, err := b.Scan(ctx)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	out := map[string]int{}
	for _, e := range entries {
		out[e.Run] = e.Count
	}
	return out
}

// TestBacklogStaleWriteLoses proves the handler's write is the authority
// (Kin review 2, round 2): Restate serializes a run's handlers, so a write that
// lands between a handler's read and its write can only be a delayed, stale
// write from an earlier handler. The handler re-reads and writes again, so its
// value stays, for an update, a create and a delete.
func TestBacklogStaleWriteLoses(t *testing.T) {
	b, ctx := openBacklog(t)
	tk := tenancy.KeyFor("https://a.example", "t1")
	app := telemetry.AppNameFromRegistry("app-a")
	note := func(run string, q []runsignals.Queued) {
		t.Helper()
		if err := b.Note(ctx, tk, run, runsignals.BacklogNote{App: app, Queue: q, StallAfter: time.Minute}); err != nil {
			t.Fatalf("Note: %v", err)
		}
	}
	// stale runs once, between the handler's first read and its write.
	interleave := func(stale func()) {
		var restore func()
		restore = runsignals.SetAfterBacklogReadForTest(func() {
			restore()
			stale()
		})
		t.Cleanup(restore)
	}

	// The handler empties the queue; an earlier handler's [1 2] lands late.
	note("run-del", queue(1, 2))
	interleave(func() { note("run-del", queue(1, 2)) })
	note("run-del", nil)
	// The handler pops 1; the earlier [1 2 3] lands late.
	note("run-upd", queue(1, 2, 3))
	interleave(func() { note("run-upd", queue(1, 2, 3)) })
	note("run-upd", queue(2, 3))
	// The handler creates [7]; an earlier handler's create of [5 6 7] lands late.
	interleave(func() { note("run-new", queue(5, 6, 7)) })
	note("run-new", queue(7))

	got := counts(ctx, t, b)
	for run, want := range map[string]int{"run-del": 0, "run-upd": 2, "run-new": 1} {
		if got[run] != want {
			t.Errorf("%s: %d pending, want the handler's %d over the stale write (all: %v)", run, got[run], want, got)
		}
	}
}

// TestBacklogBucketOutlivesEveryCutoff proves the index's backstop MaxAge never
// expires an entry before its signal cutoff (Kin review 1): an entry is
// written at or after the run's start, and its cutoff is at most the run
// records' retention after that start.
func TestBacklogBucketOutlivesEveryCutoff(t *testing.T) {
	b, ctx := openBacklog(t)
	status, err := b.Status(ctx)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if status.TTL() < runrecord.Retention {
		t.Fatalf("backlog bucket TTL = %s, want at least the run retention %s", status.TTL(), runrecord.Retention)
	}
}

// TestObjectValidateBackoff proves an outbox whose backoff could not keep its
// backlog entries fresh within their bound refuses to start (Kin review 1).
func TestObjectValidateBackoff(t *testing.T) {
	for name, tc := range map[string]struct {
		o  runsignals.Object
		ok bool
	}{
		"defaults":              {runsignals.Object{}, true},
		"test schedule":         {runsignals.Object{InitialBackoff: 100 * time.Millisecond, MaxBackoff: 400 * time.Millisecond}, true},
		"initial above max":     {runsignals.Object{InitialBackoff: time.Minute, MaxBackoff: time.Second}, false},
		"negative":              {runsignals.Object{MaxBackoff: -time.Second}, false},
		"max beyond the bucket": {runsignals.Object{MaxBackoff: runrecord.Retention}, false},
	} {
		if err := tc.o.Validate(); (err == nil) != tc.ok {
			t.Errorf("%s: Validate() = %v, want ok=%v", name, err, tc.ok)
		}
	}
	if got := (&runsignals.Object{MaxBackoff: 400 * time.Millisecond}).StallAfter(); got != 1200*time.Millisecond {
		t.Errorf("StallAfter = %s, want 3 x MaxBackoff", got)
	}
	if got := (&runsignals.Object{}).StallAfter(); got != 3*runsignals.DefaultMaxBackoff {
		t.Errorf("default StallAfter = %s, want 3 x DefaultMaxBackoff", got)
	}
}

// TestBacklogScannerDeleteLosesToRewrite proves the scanner's delete, at the
// revision it read, loses to a handler's write that landed after that read
// (Kin review minor 4).
func TestBacklogScannerDeleteLosesToRewrite(t *testing.T) {
	b, ctx := openBacklog(t)
	tk := tenancy.KeyFor("https://a.example", "t1")
	n := runsignals.BacklogNote{App: telemetry.AppNameFromRegistry("app-a"), Queue: queue(1), StallAfter: time.Minute}
	if err := b.Note(ctx, tk, "run-1", n); err != nil {
		t.Fatalf("Note: %v", err)
	}
	read, err := b.Scan(ctx)
	if err != nil || len(read) != 1 {
		t.Fatalf("Scan = %v, %v", read, err)
	}
	n.Queue = queue(1, 2)
	if err := b.Note(ctx, tk, "run-1", n); err != nil {
		t.Fatalf("Note: %v", err)
	}
	if err := b.Delete(ctx, tk, "run-1", read[0].Revision); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if got := counts(ctx, t, b); got["run-1"] != 2 {
		t.Fatalf("after a stale scanner delete: %v, want the handler's 2 pending", got)
	}
}

// TestQueueStateTypeHasNoIDs audits the scanner's answer type (Kin review
// round 3, minor 2): only a presence flag and a length, no string, byte or
// nested field that could carry an id, a binding or a body.
func TestQueueStateTypeHasNoIDs(t *testing.T) {
	typ := reflect.TypeOf(runsignals.QueueState{})
	want := map[string]reflect.Kind{"Present": reflect.Bool, "Length": reflect.Int}
	if typ.NumField() != len(want) {
		t.Fatalf("QueueState has %d fields, want %d", typ.NumField(), len(want))
	}
	for i := range typ.NumField() {
		f := typ.Field(i)
		if k, ok := want[f.Name]; !ok || f.Type.Kind() != k {
			t.Errorf("QueueState field %s %s is not allowed", f.Name, f.Type)
		}
	}
}
