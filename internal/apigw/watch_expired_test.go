package apigw_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/nats-io/nats.go/jetstream"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/runrecord"
)

// TestWatchRunEventsExpired answers OutOfRange events_expired, never an empty
// stream, when the events a caller asks for are past retention (§17): an
// after_seq older than the run's oldest retained event, and an ended run with
// no event left.
func TestWatchRunEventsExpired(t *testing.T) {
	t.Parallel()
	f := newWatchFixture(t, watchFixtureOpts{})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Three events; the first is purged as if it aged out.
	tk := f.seedRun(watchIssuer, watchTenantID, watchRunID, events.RunStarted, events.TextMessageContent, events.TextMessageContent)
	stream, err := f.js.Stream(ctx, natsx.StreamRunEvents)
	if err != nil {
		t.Fatalf("stream: %v", err)
	}
	first, err := stream.GetMsg(ctx, 1, jetstream.WithGetMsgSubject(events.Subject(watchRunID)))
	if err != nil {
		t.Fatalf("first message: %v", err)
	}
	if err := stream.DeleteMsg(ctx, first.Sequence); err != nil {
		t.Fatalf("delete: %v", err)
	}
	req := watchReq(watchRunID, f.token(f.app, watchIssuer, watchTenantID, watchRunID))
	req.Msg.AfterSeq = first.Sequence
	got, err := drainStream(f.runs.WatchRun(ctx, req))
	requireEventsExpired(t, "after_seq older than retention", got, err)

	// A caller that saw a retained event still gets the rest.
	req = watchReq(watchRunID, f.token(f.app, watchIssuer, watchTenantID, watchRunID))
	req.Msg.AfterSeq = first.Sequence + 1
	f.publish(tk, watchRunID, events.RunFinished)
	got, err = drainStream(f.runs.WatchRun(ctx, req))
	if err != nil || len(got) != 2 {
		t.Fatalf("WatchRun after a retained seq = %d events, %v; want 2, nil", len(got), err)
	}

	// An ended run whose events are all gone.
	f.putStatusRun(watchIssuer, watchTenantID, "run-gone", func(r *runrecord.Record) { r.State = runrecord.StateFinished })
	got, err = drainStream(f.runs.WatchRun(ctx, watchReq("run-gone", f.token(f.app, watchIssuer, watchTenantID, "run-gone"))))
	requireEventsExpired(t, "ended run without events", got, err)
}

func requireEventsExpired(t *testing.T, what string, got []*v1.RunEvent, err error) {
	t.Helper()
	if len(got) != 0 {
		t.Fatalf("%s: delivered %d events, want none", what, len(got))
	}
	if connect.CodeOf(err) != connect.CodeOutOfRange {
		t.Fatalf("%s: %v, want OutOfRange", what, err)
	}
	var ce *connect.Error
	if !errors.As(err, &ce) || !strings.HasPrefix(ce.Message(), "events_expired") {
		t.Fatalf("%s: message = %v, want events_expired", what, err)
	}
}

// TestWatchStreamClosesAtRunEnd (WAT-10) closes an open stream after the run's
// final event, and at the run's maximum end (or held_until for a held run) at
// the latest, with a fake clock.
func TestWatchStreamClosesAtRunEnd(t *testing.T) {
	t.Parallel()
	base := time.Now().UTC().Truncate(time.Second)
	clock := newWatchClock(base)
	f := newWatchFixture(t, watchFixtureOpts{clock: clock.Now})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// After the final event.
	tk := f.putStatusRun(watchIssuer, watchTenantID, "run-final", nil)
	f.publish(tk, "run-final", events.RunStarted, events.RunFinished)
	got, err := drainStream(f.runs.WatchRun(ctx, watchReq("run-final", f.token(f.app, watchIssuer, watchTenantID, "run-final"))))
	if err != nil || len(got) != 2 {
		t.Fatalf("final event: %d events, %v; want the stream closed after 2", len(got), err)
	}

	// At the maximum end: the run never publishes its final event, and the
	// gateway's clock is two seconds before the run's maximum end.
	tk = f.putStatusRun(watchIssuer, watchTenantID, "run-stuck", func(r *runrecord.Record) {
		r.MaxEnd = base.Add(2 * time.Second).Unix()
	})
	f.publish(tk, "run-stuck", events.RunStarted)
	start := time.Now()
	got, err = drainStream(f.runs.WatchRun(ctx, watchReq("run-stuck", f.token(f.app, watchIssuer, watchTenantID, "run-stuck"))))
	if err != nil || len(got) != 1 {
		t.Fatalf("max end: %d events, %v; want 1 and a clean close", len(got), err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("the stream stayed open %v past the run's maximum end", d)
	}

	// At held_until for a held run, even when its maximum end is later.
	tk = f.putStatusRun(watchIssuer, watchTenantID, "run-held-watch", func(r *runrecord.Record) {
		r.State = runrecord.StateHeld
		r.MaxEnd = base.Add(time.Hour).Unix()
		r.HeldUntil = base.Add(2 * time.Second).Unix()
	})
	f.publish(tk, "run-held-watch", events.RunStarted)
	start = time.Now()
	got, err = drainStream(f.runs.WatchRun(ctx, watchReq("run-held-watch", f.token(f.app, watchIssuer, watchTenantID, "run-held-watch"))))
	if err != nil || len(got) != 1 {
		t.Fatalf("held_until: %d events, %v; want 1 and a clean close", len(got), err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("the held run's stream stayed open %v past held_until", d)
	}
}

// TestShredMakesEventsUnreadable is R5's (ShredRun/ShredThread).
func TestShredMakesEventsUnreadable(t *testing.T) {
	t.Skip("R5: ShredRun/ShredThread")
}
