package apigw_test

import (
	"reflect"
	"strings"
	"testing"

	"connectrpc.com/connect"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/internal/labels"
)

// TestMessagesDigestFullHistory proves an app without context may send its full
// history when the token's messages digest matches it, and the run receives it.
func TestMessagesDigestFullHistory(t *testing.T) {
	t.Parallel()
	stored := storedSettings("t1", "s1", 1, labels.Label{Level: "internal"})
	f := newAppSendFixtureWithContext(t, nil, stored, false)
	msgs := []*v1.Message{
		{Id: "m1", Role: "user", Content: "first"},
		{Id: "m2", Role: "assistant", Content: "reply"},
		{Id: "m3", Role: "user", Content: "now"},
	}
	token := f.message("s1", "t1", 1, "", msgs...)
	ctx, cancel := appTestContext(t)
	defer cancel()

	res, err := f.clients.app.SendMessage(ctx, appThreadRequest(token, &threadsv1.SendMessageRequest{
		ThreadId: "s1",
		Messages: msgs,
	}))
	if err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	if got := res.Msg.GetRunId(); got != "r1" {
		t.Fatalf("run id = %q, want r1", got)
	}
	sent := f.sender.sentInput()
	if len(sent.Messages) != 3 {
		t.Fatalf("run messages = %d, want 3", len(sent.Messages))
	}
	for i, want := range []string{"first", "reply", "now"} {
		if sent.Messages[i].Content != want {
			t.Errorf("run message %d = %q, want %q", i, sent.Messages[i].Content, want)
		}
	}
}

// TestMessagesDigestMismatch (HIS-3) proves one changed byte in the content,
// label or a tool call of the request's messages makes the digest differ and
// refuses the message.
func TestMessagesDigestMismatch(t *testing.T) {
	t.Parallel()
	base := func() []*v1.Message {
		return []*v1.Message{
			{Id: "m1", Role: "user", Content: "What is the weather in Ghent?", Label: "internal"},
			{
				Id: "m2", Role: "assistant", Content: "", Label: "internal",
				ToolCalls: []*v1.ToolCall{{
					Id: "call_1", Name: "weather", ArgumentsJson: `{"city":"Ghent"}`,
				}},
			},
			{Id: "m3", Role: "tool", Content: "12°C, light rain", ToolCallId: "call_1", Label: "internal"},
			{Id: "m4", Role: "user", Content: "thanks", Label: "internal"},
		}
	}
	tests := []struct {
		name   string
		mutate func([]*v1.Message)
	}{
		{
			name: "content",
			mutate: func(msgs []*v1.Message) {
				msgs[0].Content = "What is the weather in Ghent!"
			},
		},
		{
			name: "label",
			mutate: func(msgs []*v1.Message) {
				msgs[0].Label = "confidential"
			},
		},
		{
			name: "tool call",
			mutate: func(msgs []*v1.Message) {
				msgs[1].ToolCalls[0].ArgumentsJson = `{"city":"Gent"}`
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			stored := storedSettings("t1", "s1", 1,
				labels.Label{Level: "confidential", Compartments: []string{}})
			f := newAppSendFixtureWithContext(t, nil, stored, false)
			token := f.message("s1", "t1", 1, "", base()...)
			changed := base()
			tt.mutate(changed)
			ctx, cancel := appTestContext(t)
			defer cancel()

			_, err := f.clients.app.SendMessage(ctx, appThreadRequest(token, &threadsv1.SendMessageRequest{
				ThreadId: "s1",
				Messages: changed,
			}))
			if code := connect.CodeOf(err); code != connect.CodeUnauthenticated {
				t.Fatalf("code = %v, want Unauthenticated (err: %v)", code, err)
			}
			if f.sender.started() {
				t.Error("the run started with a mismatched messages digest")
			}
		})
	}
}

// TestMessagesHistoryClaimRefused proves a token carrying the former history
// claim is refused as an unknown member even when its messages digest is valid,
// and that an app with context still refuses request history.
func TestMessagesHistoryClaimRefused(t *testing.T) {
	t.Parallel()
	ceiling := labels.Label{Level: "internal"}

	t.Run("history claim", func(t *testing.T) {
		t.Parallel()
		stored := storedSettings("t1", "s1", 1, ceiling)
		f := newAppSendFixtureWithContext(t, nil, stored, true)
		msgs := []*v1.Message{{Id: "m1", Role: "user", Content: "hi"}}
		claims := messageClaimsWithoutMessages("s1", "t1", 1)
		claims["messages"] = messagesDigestOf(t, msgs)
		claims["history"] = messagesDigestOf(t, msgs)
		token := f.app.SignMessageClaims(claims)
		ctx, cancel := appTestContext(t)
		defer cancel()

		_, err := f.clients.app.SendMessage(ctx, appThreadRequest(token, &threadsv1.SendMessageRequest{
			ThreadId: "s1",
			Messages: msgs,
		}))
		if code := connect.CodeOf(err); code != connect.CodeUnauthenticated {
			t.Fatalf("code = %v, want Unauthenticated (err: %v)", code, err)
		}
		if f.sender.started() {
			t.Error("the run started with a history claim")
		}
	})

	t.Run("request history", func(t *testing.T) {
		t.Parallel()
		stored := storedSettings("t1", "s1", 1, ceiling)
		f := newAppSendFixtureWithContext(t, nil, stored, true)
		msgs := []*v1.Message{
			{Id: "m1", Role: "user", Content: "earlier"},
			{Id: "m2", Role: "user", Content: "now"},
		}
		token := f.message("s1", "t1", 1, "", msgs...)
		ctx, cancel := appTestContext(t)
		defer cancel()

		_, err := f.clients.app.SendMessage(ctx, appThreadRequest(token, &threadsv1.SendMessageRequest{
			ThreadId: "s1",
			Messages: msgs,
		}))
		if code := connect.CodeOf(err); code != connect.CodeInvalidArgument {
			t.Fatalf("code = %v, want InvalidArgument (err: %v)", code, err)
		}
		if f.sender.started() {
			t.Error("the run started with request history while context is on")
		}
	})
}

// TestMessagesClaimRequired (HIS-1) proves a token without the messages claim
// is refused for an app with and for an app without the context capability.
func TestMessagesClaimRequired(t *testing.T) {
	t.Parallel()
	for _, hasContext := range []bool{true, false} {
		name := "without_context"
		if hasContext {
			name = "with_context"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			stored := storedSettings("t1", "s1", 1, labels.Label{Level: "internal"})
			f := newAppSendFixtureWithContext(t, nil, stored, hasContext)
			token := f.app.SignMessageClaims(messageClaimsWithoutMessages("s1", "t1", 1))
			ctx, cancel := appTestContext(t)
			defer cancel()

			_, err := f.clients.app.SendMessage(ctx, appThreadRequest(token, &threadsv1.SendMessageRequest{
				ThreadId: "s1",
				Messages: userMessages("hi"),
			}))
			if code := connect.CodeOf(err); code != connect.CodeUnauthenticated {
				t.Fatalf("code = %v, want Unauthenticated (err: %v)", code, err)
			}
			if f.sender.started() {
				t.Error("the run started without the messages claim")
			}
		})
	}
}

// TestMessagesLabelledAtCeiling proves caller-sent history counts at the
// thread's ceiling: an empty or lower message label still starts the run at the
// ceiling.
func TestMessagesLabelledAtCeiling(t *testing.T) {
	t.Parallel()
	ceiling := labels.Label{Level: "confidential", Compartments: []string{}}
	stored := storedSettings("t1", "s1", 1, ceiling)
	f := newAppSendFixtureWithContext(t, nil, stored, false)
	msgs := []*v1.Message{
		{Id: "m1", Role: "user", Content: "first", Label: "public"},
		{Id: "m2", Role: "user", Content: "now", Label: ""},
	}
	token := f.message("s1", "t1", 1, "", msgs...)
	ctx, cancel := appTestContext(t)
	defer cancel()

	if _, err := f.clients.app.SendMessage(ctx, appThreadRequest(token, &threadsv1.SendMessageRequest{
		ThreadId: "s1",
		Messages: msgs,
	})); err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	sent := f.sender.sentInput()
	if sent.Label != "confidential" {
		t.Errorf("run label = %q, want confidential", sent.Label)
	}
	if want := (labels.Label{Level: "confidential", Compartments: []string{}}); !reflect.DeepEqual(sent.StartLabel, want) {
		t.Errorf("start label = %#v, want %#v", sent.StartLabel, want)
	}
}

// TestMessagesLabelAboveCeilingRefused proves a message label above the
// thread's ceiling is refused label_above_ceiling.
func TestMessagesLabelAboveCeilingRefused(t *testing.T) {
	t.Parallel()
	stored := storedSettings("t1", "s1", 1, labels.Label{Level: "internal"})
	f := newAppSendFixtureWithContext(t, nil, stored, false)
	msgs := []*v1.Message{{Id: "m1", Role: "user", Content: "hi", Label: "confidential"}}
	token := f.message("s1", "t1", 1, "", msgs...)
	ctx, cancel := appTestContext(t)
	defer cancel()

	_, err := f.clients.app.SendMessage(ctx, appThreadRequest(token, &threadsv1.SendMessageRequest{
		ThreadId: "s1",
		Messages: msgs,
	}))
	if code := connect.CodeOf(err); code != connect.CodeFailedPrecondition {
		t.Fatalf("code = %v, want FailedPrecondition (err: %v)", code, err)
	}
	if !strings.Contains(err.Error(), "label_above_ceiling") {
		t.Errorf("error = %q, want label_above_ceiling", err)
	}
	if f.sender.started() {
		t.Error("the run started with a message label above the ceiling")
	}
}

// TestMessagesUnknownLevelRefused proves an unknown message label is refused as
// invalid_argument.
func TestMessagesUnknownLevelRefused(t *testing.T) {
	t.Parallel()
	stored := storedSettings("t1", "s1", 1, labels.Label{Level: "internal"})
	f := newAppSendFixtureWithContext(t, nil, stored, false)
	msgs := []*v1.Message{{Id: "m1", Role: "user", Content: "hi", Label: "secret"}}
	token := f.message("s1", "t1", 1, "", msgs...)
	ctx, cancel := appTestContext(t)
	defer cancel()

	_, err := f.clients.app.SendMessage(ctx, appThreadRequest(token, &threadsv1.SendMessageRequest{
		ThreadId: "s1",
		Messages: msgs,
	}))
	if code := connect.CodeOf(err); code != connect.CodeInvalidArgument {
		t.Fatalf("code = %v, want InvalidArgument (err: %v)", code, err)
	}
	if f.sender.started() {
		t.Error("the run started with an unknown message label")
	}
}
