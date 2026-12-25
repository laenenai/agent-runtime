package session

import (
	"testing"
	"time"

	"github.com/nats-io/nats.go"

	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// TestConfirmBackstopArchive pins the confirmation the runtime owes a node
// that reported a backstop expiry: after the staged archive is durably
// finalized, the node waiting on its VM must learn so on
// sandbox.node.<node>.<sid>.archived, with the expiry's claim as the
// payload, and nothing may be published for identifiers that would not pass
// validation.
func TestConfirmBackstopArchive(t *testing.T) {
	nc, _ := testenv.NATS(t)

	got := make(chan string, 1)
	sub, err := nc.Subscribe(proto.SubjArchived("n1", "s1"), func(m *nats.Msg) {
		got <- string(m.Data)
	})
	if err != nil {
		t.Fatalf("subscribe: %v", err)
	}
	t.Cleanup(func() { _ = sub.Unsubscribe() })
	if err := nc.Flush(); err != nil {
		t.Fatalf("flush: %v", err)
	}

	res := proto.Result{Kind: proto.ResultExpired, CommandID: "k2"}
	if err := confirmBackstopArchive(nc, "n1", "s1", res); err != nil {
		t.Fatalf("confirm the finalized archive: %v", err)
	}
	select {
	case claim := <-got:
		if claim != "k2" {
			t.Fatalf("confirmation payload = %q, want the expiry's claim %q", claim, "k2")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no confirmation arrived on the archived subject")
	}

	for _, bad := range []struct {
		nodeID, sid, claim string
	}{
		{"n.1", "s1", "k2"},
		{"n1", "s.1", "k2"},
		{"n1", "s1", "k 2"},
		{"", "s1", "k2"},
	} {
		res := proto.Result{Kind: proto.ResultExpired, CommandID: bad.claim}
		if err := confirmBackstopArchive(nc, bad.nodeID, bad.sid, res); err == nil {
			t.Fatalf("confirming for node %q session %q claim %q was accepted", bad.nodeID, bad.sid, bad.claim)
		}
	}
	select {
	case claim := <-got:
		t.Fatalf("an invalid confirmation published payload %q", claim)
	case <-time.After(200 * time.Millisecond):
	}
}
