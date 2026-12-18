package apigw

import (
	"errors"
	"testing"

	"connectrpc.com/connect"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// TestWatchNoEventAfterReplacement proves an event that reaches the send step
// together with a lost lease is aborted, never sent.
func TestWatchNoEventAfterReplacement(t *testing.T) {
	lost := make(chan struct{})
	close(lost)
	sent := 0
	err := deliverWatchEvent(lost, events.Event{
		TenantKey: tenancy.KeyFor("https://watch.example", "t1"),
		RunID:     "r1",
		Type:      events.RunStarted,
	}, func(*v1.RunEvent) error {
		sent++
		return nil
	})
	if sent != 0 {
		t.Fatalf("sent %d events after the lease was lost, want none", sent)
	}
	if connect.CodeOf(err) != connect.CodeAborted {
		t.Fatalf("code = %v, want Aborted (err: %v)", connect.CodeOf(err), err)
	}
	var connectErr *connect.Error
	if !errors.As(err, &connectErr) || connectErr.Message() != "replaced by a newer watch" {
		t.Fatalf("error = %v, want message %q", err, "replaced by a newer watch")
	}
}
