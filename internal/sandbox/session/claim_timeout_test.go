package session

import (
	"context"
	"strings"
	"testing"
	"time"

	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// TestEnsureWithoutNodeTimesOut checks that a session nobody claims gives up
// instead of blocking the object forever. The shortened claimTimeout is what a
// caller would otherwise wait two minutes for.
func TestEnsureWithoutNodeTimesOut(t *testing.T) {
	if testing.Short() {
		t.Skip("sandbox session claim timeout test needs Docker for Restate")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	nc, js := testenv.NATS(t)
	old := claimTimeout
	claimTimeout = 2 * time.Second
	t.Cleanup(func() { claimTimeout = old })

	ing := testenv.RestateEndpoint(t, restate.Reflect(&Object{NC: nc, JS: js, Keys: testenv.Keys(t)}))

	// No daemon is started, so nothing can claim the session.
	var a Assignment
	err := ing.Call(ctx, "SandboxSession", "nocap", "Ensure", EnsureRequest{TenantKey: tenancy.KeyFor("https://issuer.test", "t1"), Thread: "th1", Image: "base"}, &a)
	if err == nil {
		t.Fatal("Ensure succeeded without a node")
	}
	if !strings.Contains(err.Error(), "no sandbox capacity") {
		t.Fatalf("Ensure error = %v, want it to mention no sandbox capacity", err)
	}

	var got Assignment
	if err := ing.Call(ctx, "SandboxSession", "nocap", "GetAssignment", nil, &got); err != nil {
		t.Fatalf("GetAssignment: %v", err)
	}
	if got.Status != "" {
		t.Fatalf("status after claim timeout = %q, want empty", got.Status)
	}
	if got.PendingAwakeable != "" {
		t.Fatalf("pending awakeable after claim timeout = %q, want empty", got.PendingAwakeable)
	}
}

// TestCommandBackoff pins the delay between command attempts. A node that is
// reconnecting answers "no responders" instantly, so retrying without a delay
// gives up before it can come back.
func TestCommandBackoff(t *testing.T) {
	want := []time.Duration{
		200 * time.Millisecond,
		400 * time.Millisecond,
		800 * time.Millisecond,
		1600 * time.Millisecond,
	}
	for attempt, w := range want {
		if got := commandBackoff(attempt); got != w {
			t.Errorf("commandBackoff(%d) = %s, want %s", attempt, got, w)
		}
	}
	if got := commandBackoff(len(want)); got != want[len(want)-1] {
		t.Errorf("commandBackoff beyond the schedule = %s, want the last delay %s", got, want[len(want)-1])
	}
}
