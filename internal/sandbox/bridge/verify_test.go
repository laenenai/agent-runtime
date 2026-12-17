package bridge_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/sandbox/bridge"
	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
	"github.com/laenenai/agent-runtime/internal/sandbox/session"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func withAw(r proto.Result, aw string) proto.Result {
	r.AwakeableID = aw
	return r
}

// TestVerify is the trust boundary between an untrusted sandbox node and a
// waiting sandbox session: only the node the session was assigned to may claim
// it, and only the holder of the session's current awakeable may answer.
func TestVerify(t *testing.T) {
	active := session.Assignment{NodeID: "n1", Status: "active", PendingAwakeable: "aw1"}
	pending := session.Assignment{Status: "pending", PendingAwakeable: "aw0"}
	cmd := proto.Result{Kind: proto.ResultCommand, SessionID: "s1", AwakeableID: "aw1"}
	cases := []struct {
		name, node, sid string
		a               session.Assignment
		r               proto.Result
		ok              bool
	}{
		{"good command", "n1", "s1", active, cmd, true},
		{"wrong node", "n2", "s1", active, cmd, false},
		{"wrong awakeable", "n1", "s1", active, withAw(cmd, "awX"), false},
		{"sid mismatch", "n1", "s2", active, cmd, false},
		{"claim while pending", "n3", "s1", pending, proto.Result{Kind: proto.ResultAssigned, SessionID: "s1", AwakeableID: "aw0", NodeID: "n3"}, true},
		{"claim spoofs node", "n3", "s1", pending, proto.Result{Kind: proto.ResultAssigned, SessionID: "s1", AwakeableID: "aw0", NodeID: "n1"}, false},
		{"claim when active", "n1", "s1", active, proto.Result{Kind: proto.ResultAssigned, SessionID: "s1", AwakeableID: "aw1", NodeID: "n1"}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := bridge.Verify(c.node, c.sid, c.a, c.r)
			if (err == nil) != c.ok {
				t.Fatalf("Verify = %v, want ok=%v", err, c.ok)
			}
		})
	}
}

// TestBridgeAcceptsExpiredOnlyFromAssignedNode pins the backstop rule: a
// sandboxd expiry is a lifecycle notice for an active sandbox, and only the
// node that holds it may report one. Another node, or an inactive sandbox, is
// a security event.
func TestBridgeAcceptsExpiredOnlyFromAssignedNode(t *testing.T) {
	t.Parallel()
	active := session.Assignment{NodeID: "n1", Status: "active"}
	expired := proto.Result{Kind: proto.ResultExpired, SessionID: "s1", NodeID: "n1"}

	if err := bridge.Verify("n1", "s1", active, expired); err != nil {
		t.Errorf("Verify(assigned node) = %v, want nil", err)
	}
	if err := bridge.Verify("n2", "s1", active, expired); err == nil {
		t.Error("Verify accepted an expiry from a node that is not assigned")
	}
	inactive := session.Assignment{NodeID: "n1", Status: "expired"}
	if err := bridge.Verify("n1", "s1", inactive, expired); err == nil {
		t.Error("Verify accepted an expiry for an inactive sandbox")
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
	a := session.Assignment{TenantKey: tenancy.KeyFor("https://issuer.test", "t1"), NodeID: "n1", Status: "active"}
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
	if want := tenancy.KeyFor("https://issuer.test", "t1").String(); e.Tenant != want {
		t.Errorf("Tenant = %q, want the tenant key %q", e.Tenant, want)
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
	a := session.Assignment{TenantKey: tenancy.KeyFor("https://issuer.test", "t1"), NodeID: "n1", Status: "destroyed"}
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
	a := session.Assignment{TenantKey: tenancy.KeyFor("https://issuer.test", "t1"), NodeID: "n1", Status: "active"}
	if err := bridge.RelayFrame("n1", "r1", a, []byte(`not json`), pub); err == nil {
		t.Fatal("RelayFrame accepted a malformed frame")
	}
	if len(pub.events) != 0 {
		t.Fatalf("published %d events, want 0", len(pub.events))
	}
}
