package apigw_test

import (
	"reflect"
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
	token := f.message("s1", "t1", 5, "", userMessages("hi")...)

	ctx, cancel := appTestContext(t)
	defer cancel()
	_, err := f.clients.app.SendMessage(ctx, appThreadRequest(token, &threadsv1.SendMessageRequest{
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

// TestCallerSentHistoryLabelledAtCeiling proves caller-sent history is counted
// at the thread's ceiling label, never lower (design §12.4): a message labelled
// public on a confidential thread starts the run at the ceiling.
func TestCallerSentHistoryLabelledAtCeiling(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	ceiling := labels.Label{Level: "confidential", Compartments: []string{"hr"}}
	stored := storedSettings("t1", "s1", 1, ceiling)
	f := newAppSendFixtureWithContext(t, js, stored, true)
	token := f.message("s1", "t1", 1, "", &v1.Message{Id: "m1", Role: "user", Content: "hi", Label: "public"})

	ctx, cancel := appTestContext(t)
	defer cancel()
	if _, err := f.clients.app.SendMessage(ctx, appThreadRequest(token, &threadsv1.SendMessageRequest{
		ThreadId: "s1",
		Messages: []*v1.Message{{Id: "m1", Role: "user", Content: "hi", Label: "public"}},
	})); err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	sent := f.sender.sentInput()
	if !reflect.DeepEqual(sent.StartLabel, ceiling) {
		t.Errorf("start label = %#v, want the ceiling %#v", sent.StartLabel, ceiling)
	}
	if sent.Label != ceiling.Level {
		t.Errorf("run label = %q, want the ceiling level %q", sent.Label, ceiling.Level)
	}
}
