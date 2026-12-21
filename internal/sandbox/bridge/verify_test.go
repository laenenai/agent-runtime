package bridge_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/sandbox/bridge"
	"github.com/laenenai/agent-runtime/internal/sandbox/session"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

type fakePub struct {
	events []events.Event
}

func (p *fakePub) Publish(_ context.Context, e events.Event) error {
	p.events = append(p.events, e)
	return nil
}

// TestRelayFrame checks that a node's output frame becomes one run event, and
// that a frame from a node the session is not assigned to is refused without
// publishing.
func TestRelayFrame(t *testing.T) {
	pub := &fakePub{}
	a := session.RelayView{TenantKey: tenancy.KeyFor("https://issuer.test", "t1"), NodeID: "n1", Status: "active"}
	must(t, bridge.RelayFrame("n1", "r1", a, []byte(`{"job_id":"r1-1","stream":"stdout","data":"hi"}`), pub))

	if len(pub.events) != 1 {
		t.Fatalf("published %d events, want 1", len(pub.events))
	}
	e := pub.events[0]
	if e.Type != events.Custom {
		t.Errorf("Type = %q, want %q", e.Type, events.Custom)
	}
	if e.RunID != "r1" {
		t.Errorf("RunID = %q, want r1", e.RunID)
	}
	if want := tenancy.KeyFor("https://issuer.test", "t1"); e.TenantKey != want {
		t.Errorf("TenantKey = %q, want the tenant key %q", e.TenantKey, want)
	}
	var payload struct {
		Name   string `json:"name"`
		JobID  string `json:"job_id"`
		Stream string `json:"stream"`
		Data   string `json:"data"`
	}
	if err := json.Unmarshal(e.Payload, &payload); err != nil {
		t.Fatalf("payload: %v", err)
	}
	if payload.Name != "sandbox.output" {
		t.Errorf("payload name = %q", payload.Name)
	}
	if payload.JobID != "r1-1" || payload.Stream != "stdout" || payload.Data != "hi" {
		t.Errorf("payload = %+v", payload)
	}

	err := bridge.RelayFrame("n2", "r1", a, []byte(`{}`), pub)
	if err == nil {
		t.Fatal("RelayFrame accepted a frame from a node the session is not on")
	}
	if len(pub.events) != 1 {
		t.Fatalf("published %d events after a rejected frame, want 1", len(pub.events))
	}
}

// TestRelayFrameRejectsInactive checks the other half of the same rule: an
// inactive session has no output to show.
func TestRelayFrameRejectsInactive(t *testing.T) {
	pub := &fakePub{}
	a := session.RelayView{TenantKey: tenancy.KeyFor("https://issuer.test", "t1"), NodeID: "n1", Status: "destroyed"}
	if err := bridge.RelayFrame("n1", "r1", a, []byte(`{"data":"hi"}`), pub); err == nil {
		t.Fatal("RelayFrame accepted a frame for an inactive session")
	}
	if len(pub.events) != 0 {
		t.Fatalf("published %d events, want 0", len(pub.events))
	}
}

// TestRelayFrameRejectsGarbage checks that a malformed frame never becomes an
// event.
func TestRelayFrameRejectsGarbage(t *testing.T) {
	pub := &fakePub{}
	a := session.RelayView{TenantKey: tenancy.KeyFor("https://issuer.test", "t1"), NodeID: "n1", Status: "active"}
	if err := bridge.RelayFrame("n1", "r1", a, []byte(`not json`), pub); err == nil {
		t.Fatal("RelayFrame accepted a malformed frame")
	}
	if len(pub.events) != 0 {
		t.Fatalf("published %d events, want 0", len(pub.events))
	}
}
