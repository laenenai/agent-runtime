package events_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// testKey is the tenant key the event tests tag events with.
var testKey = tenancy.KeyFor("https://tests.example", "t1")

func TestSubject(t *testing.T) {
	t.Parallel()
	if got := events.Subject("r1"); got != "run.r1.events" {
		t.Fatal(got)
	}
}

func TestEventJSONShape(t *testing.T) {
	t.Parallel()
	e := events.Event{TenantKey: testKey, RunID: "r1", Type: events.RunStarted, TS: time.Unix(0, 0).UTC()}
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"tenant_key":"` + testKey.String() + `","run_id":"r1","event_id":"","type":"RUN_STARTED","ts":"1970-01-01T00:00:00Z"}`
	if string(b) != want {
		t.Fatalf("got  %s\nwant %s", b, want)
	}
}

func TestPublishRejectsInvalidRunID(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	err := events.NewPublisher(js).Publish(context.Background(), events.Event{TenantKey: testKey, RunID: "a.b", Type: events.RunStarted})
	if err == nil {
		t.Fatal("want error")
	}
}

// TestPublishRejectsMissingTenantKey proves an event without a well-formed
// tenant key is refused: it could not be read back, and no run may have
// unowned events.
func TestPublishRejectsMissingTenantKey(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	err := events.NewPublisher(js).Publish(context.Background(), events.Event{RunID: "r1", Type: events.RunStarted})
	if !errors.Is(err, tenancy.ErrInvalidKey) {
		t.Fatalf("Publish without a tenant key = %v, want %v", err, tenancy.ErrInvalidKey)
	}
}

// TestEventNeverCarriesRawTenant proves the stored envelope names the tenant
// only by its key: no "tenant" field and no raw tenant id.
func TestEventNeverCarriesRawTenant(t *testing.T) {
	t.Parallel()
	const raw = "acme-raw-tenant"
	e := events.Event{TenantKey: tenancy.KeyFor("https://tests.example", raw), RunID: "r1", Type: events.RunStarted}
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), raw) || strings.Contains(string(b), `"tenant"`) {
		t.Fatalf("event %s carries the raw tenant", b)
	}
}

func collect(t *testing.T, ch <-chan events.Event, err error) []events.Event {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	var out []events.Event
	timeout := time.After(2 * time.Second)
	for {
		select {
		case e, ok := <-ch:
			if !ok {
				return out
			}
			out = append(out, e)
		case <-timeout:
			t.Fatalf("channel not closed; got %d events", len(out))
		}
	}
}

func TestReplay(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	_, js := testenv.NATS(t)
	pub := events.NewPublisher(js)
	for _, ty := range []events.Type{events.RunStarted, events.TextMessageContent, events.TextMessageContent, events.RunFinished} {
		if err := pub.Publish(ctx, events.Event{TenantKey: testKey, RunID: "r1", Type: ty}); err != nil {
			t.Fatal(err)
		}
	}
	// Another run's events must not leak into r1's replay.
	if err := pub.Publish(ctx, events.Event{TenantKey: testKey, RunID: "r2", Type: events.RunStarted}); err != nil {
		t.Fatal(err)
	}

	ch, err := events.Replay(ctx, js, "r1", 0)
	all := collect(t, ch, err)
	if len(all) != 4 {
		t.Fatalf("got %d events, want 4", len(all))
	}
	for i, e := range all {
		if e.Seq != uint64(i+1) || e.RunID != "r1" {
			t.Errorf("event %d: seq %d run %s", i, e.Seq, e.RunID)
		}
	}
	if all[3].Type != events.RunFinished {
		t.Errorf("last type %s", all[3].Type)
	}

	ch, err = events.Replay(ctx, js, "r1", 2)
	tail := collect(t, ch, err)
	if len(tail) != 2 || tail[0].Seq != 3 {
		t.Fatalf("tail: %+v", tail)
	}
}

func TestReplayFollowsLiveEvents(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	_, js := testenv.NATS(t)
	pub := events.NewPublisher(js)
	ch, err := events.Replay(ctx, js, "r1", 0)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_ = pub.Publish(ctx, events.Event{TenantKey: testKey, RunID: "r1", Type: events.RunStarted})
		_ = pub.Publish(ctx, events.Event{TenantKey: testKey, RunID: "r1", Type: events.RunError})
	}()
	got := collect(t, ch, nil)
	if len(got) != 2 || got[1].Type != events.RunError {
		t.Fatalf("got %+v", got)
	}
}

func TestReplayStopsOnContextCancel(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	ctx, cancel := context.WithCancel(context.Background())
	ch, err := events.Replay(ctx, js, "r1", 0)
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	collect(t, ch, nil) // must close within the timeout
}

// TestHistoryReturnsWithoutATerminalEvent proves History reads what a run has
// published so far and returns, where Replay would keep following the run.
func TestHistoryReturnsWithoutATerminalEvent(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	pub := events.NewPublisher(js)
	for _, typ := range []events.Type{events.RunStarted, events.StepStarted} {
		if err := pub.Publish(ctx, events.Event{TenantKey: testKey, RunID: "r1", Type: typ}); err != nil {
			t.Fatal(err)
		}
	}
	got, err := events.History(ctx, js, "r1")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Type != events.RunStarted || got[1].Type != events.StepStarted {
		t.Fatalf("history = %+v, want the two published events", got)
	}
}

// TestHistoryRejectsInvalidRunID proves a run ID that would become a subject
// filter is validated first.
func TestHistoryRejectsInvalidRunID(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	if _, err := events.History(context.Background(), js, "a.b"); !errors.Is(err, natsx.ErrInvalidID) {
		t.Fatalf("History error = %v, want %v", err, natsx.ErrInvalidID)
	}
}
