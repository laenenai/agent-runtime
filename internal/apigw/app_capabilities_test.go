package apigw_test

import (
	"testing"

	"connectrpc.com/connect"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/internal/labels"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// TestCapabilityOffNoCallback proves that with the context capability off the
// runtime refuses a message naming a newer settings version instead of calling
// the app's GetThreadSettings endpoint.
func TestCapabilityOffNoCallback(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	ceiling := labels.Label{Level: "confidential", Compartments: []string{}}
	stored := storedSettings("t1", "s1", 4, ceiling)
	f := newAppSendFixtureWithContext(t, js, stored, false)

	fresh := storedSettings("t1", "s1", 5, ceiling)
	f.app.SetSettings("s1", f.app.SignSettings(fresh))
	token := f.message("s1", "t1", 5, "")

	ctx, cancel := appTestContext(t)
	defer cancel()
	_, err := f.clients.threads.SendMessage(ctx, appSendRequest(token, &v1.SendMessageRequest{
		ThreadId: "s1",
		Messages: []*v1.Message{{Id: "m1", Role: "user", Content: "hi"}},
	}))
	if code := connect.CodeOf(err); code != connect.CodeUnauthenticated {
		t.Fatalf("code = %v, want Unauthenticated (err: %v)", code, err)
	}
	if calls := f.app.Calls(); len(calls) != 0 {
		t.Fatalf("App calls = %+v, want none with context off", calls)
	}
	if f.sender.started() {
		t.Error("the run started although the context capability is off")
	}
}
