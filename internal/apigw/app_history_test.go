package apigw_test

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/labels"
)

// messageHistory maps the wire messages onto the history digest's input shape.
func messageHistory(messages []*v1.Message) []appauth.HistoryMessage {
	out := make([]appauth.HistoryMessage, 0, len(messages))
	for _, m := range messages {
		h := appauth.HistoryMessage{
			ID:         m.GetId(),
			Role:       m.GetRole(),
			Content:    m.GetContent(),
			ToolCallID: m.GetToolCallId(),
			Label:      m.GetLabel(),
		}
		h.ToolCalls = make([]appauth.HistoryToolCall, 0, len(m.GetToolCalls()))
		for _, call := range m.GetToolCalls() {
			h.ToolCalls = append(h.ToolCalls, appauth.HistoryToolCall{
				ID:            call.GetId(),
				Name:          call.GetName(),
				ArgumentsJSON: call.GetArgumentsJson(),
			})
		}
		out = append(out, h)
	}
	return out
}

// historyDigestOf computes the history digest of a request's messages.
func historyDigestOf(t *testing.T, messages []*v1.Message) string {
	t.Helper()
	digest, err := appauth.HistoryDigest(messageHistory(messages))
	if err != nil {
		t.Fatalf("HistoryDigest: %v", err)
	}
	return digest
}

// messageWithHistory signs a message token for the fixture's issuer and
// deployment carrying a history digest.
func (f *appSendFixture) messageWithHistory(thread, tenant string, version uint64, inputs, history string) string {
	now := time.Now()
	return f.app.SignMessage(appauth.MessageToken{
		Iss:             appSendIssuer,
		Sub:             "u1",
		Tenant:          tenant,
		Thread:          thread,
		SettingsVersion: version,
		Inputs:          inputs,
		History:         history,
		JTI:             fmt.Sprintf("j%d", now.UnixNano()),
		IAT:             now.Unix(),
		EXP:             now.Unix() + 900,
	})
}

// TestHistoryDigestMatch proves an app without context may send caller-held
// history when the token's history digest matches it, and the run receives it.
func TestHistoryDigestMatch(t *testing.T) {
	t.Parallel()
	stored := storedSettings("t1", "s1", 1, labels.Label{Level: "internal"})
	f := newAppSendFixtureWithContext(t, nil, stored, false)
	msgs := []*v1.Message{
		{Id: "m1", Role: "user", Content: "first"},
		{Id: "m2", Role: "assistant", Content: "reply"},
		{Id: "m3", Role: "user", Content: "now"},
	}
	token := f.messageWithHistory("s1", "t1", 1, "", historyDigestOf(t, msgs))
	ctx, cancel := appTestContext(t)
	defer cancel()

	res, err := f.clients.threads.SendMessage(ctx, appSendRequest(token, &v1.SendMessageRequest{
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

// TestHistoryDigestMismatch proves a history digest that differs from the
// request's messages refuses the message.
func TestHistoryDigestMismatch(t *testing.T) {
	t.Parallel()
	stored := storedSettings("t1", "s1", 1, labels.Label{Level: "internal"})
	f := newAppSendFixtureWithContext(t, nil, stored, false)
	other := []*v1.Message{{Id: "m1", Role: "user", Content: "other"}}
	msgs := []*v1.Message{{Id: "m1", Role: "user", Content: "hi"}}
	token := f.messageWithHistory("s1", "t1", 1, "", historyDigestOf(t, other))
	ctx, cancel := appTestContext(t)
	defer cancel()

	_, err := f.clients.threads.SendMessage(ctx, appSendRequest(token, &v1.SendMessageRequest{
		ThreadId: "s1",
		Messages: msgs,
	}))
	if code := connect.CodeOf(err); code != connect.CodeUnauthenticated {
		t.Fatalf("code = %v, want Unauthenticated (err: %v)", code, err)
	}
	if f.sender.started() {
		t.Error("the run started with a mismatched history digest")
	}
}

// TestHistoryRefusedWithContext proves an app with context refuses both a
// history claim and request history.
func TestHistoryRefusedWithContext(t *testing.T) {
	t.Parallel()
	ceiling := labels.Label{Level: "internal"}

	t.Run("history claim", func(t *testing.T) {
		t.Parallel()
		stored := storedSettings("t1", "s1", 1, ceiling)
		f := newAppSendFixtureWithContext(t, nil, stored, true)
		msgs := []*v1.Message{{Id: "m1", Role: "user", Content: "hi"}}
		token := f.messageWithHistory("s1", "t1", 1, "", historyDigestOf(t, msgs))
		ctx, cancel := appTestContext(t)
		defer cancel()

		_, err := f.clients.threads.SendMessage(ctx, appSendRequest(token, &v1.SendMessageRequest{
			ThreadId: "s1",
			Messages: msgs,
		}))
		if code := connect.CodeOf(err); code != connect.CodeUnauthenticated {
			t.Fatalf("code = %v, want Unauthenticated (err: %v)", code, err)
		}
		if f.sender.started() {
			t.Error("the run started with a history claim while context is on")
		}
	})

	t.Run("request history", func(t *testing.T) {
		t.Parallel()
		stored := storedSettings("t1", "s1", 1, ceiling)
		f := newAppSendFixtureWithContext(t, nil, stored, true)
		token := f.message("s1", "t1", 1, "")
		ctx, cancel := appTestContext(t)
		defer cancel()

		_, err := f.clients.threads.SendMessage(ctx, appSendRequest(token, &v1.SendMessageRequest{
			ThreadId: "s1",
			Messages: []*v1.Message{
				{Id: "m1", Role: "user", Content: "earlier"},
				{Id: "m2", Role: "user", Content: "now"},
			},
		}))
		if code := connect.CodeOf(err); code != connect.CodeInvalidArgument {
			t.Fatalf("code = %v, want InvalidArgument (err: %v)", code, err)
		}
		if f.sender.started() {
			t.Error("the run started with request history while context is on")
		}
	})
}

// TestHistoryMissingWithoutContext proves an app without context must send a
// history claim.
func TestHistoryMissingWithoutContext(t *testing.T) {
	t.Parallel()
	stored := storedSettings("t1", "s1", 1, labels.Label{Level: "internal"})
	f := newAppSendFixtureWithContext(t, nil, stored, false)
	token := f.message("s1", "t1", 1, "")
	ctx, cancel := appTestContext(t)
	defer cancel()

	_, err := f.clients.threads.SendMessage(ctx, appSendRequest(token, &v1.SendMessageRequest{
		ThreadId: "s1",
		Messages: []*v1.Message{{Id: "m1", Role: "user", Content: "hi"}},
	}))
	if code := connect.CodeOf(err); code != connect.CodeUnauthenticated {
		t.Fatalf("code = %v, want Unauthenticated (err: %v)", code, err)
	}
	if f.sender.started() {
		t.Error("the run started without a history claim while context is off")
	}
}

// TestHistoryLabelledAtCeiling proves caller-sent history counts at the
// thread's ceiling: an empty or lower message label still starts the run at the
// ceiling.
func TestHistoryLabelledAtCeiling(t *testing.T) {
	t.Parallel()
	ceiling := labels.Label{Level: "confidential", Compartments: []string{}}
	stored := storedSettings("t1", "s1", 1, ceiling)
	f := newAppSendFixtureWithContext(t, nil, stored, false)
	msgs := []*v1.Message{
		{Id: "m1", Role: "user", Content: "first", Label: "public"},
		{Id: "m2", Role: "user", Content: "now", Label: ""},
	}
	token := f.messageWithHistory("s1", "t1", 1, "", historyDigestOf(t, msgs))
	ctx, cancel := appTestContext(t)
	defer cancel()

	if _, err := f.clients.threads.SendMessage(ctx, appSendRequest(token, &v1.SendMessageRequest{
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

// TestHistoryLabelAboveCeilingRefused proves a message label above the
// thread's ceiling is refused label_above_ceiling.
func TestHistoryLabelAboveCeilingRefused(t *testing.T) {
	t.Parallel()
	stored := storedSettings("t1", "s1", 1, labels.Label{Level: "internal"})
	f := newAppSendFixtureWithContext(t, nil, stored, false)
	msgs := []*v1.Message{{Id: "m1", Role: "user", Content: "hi", Label: "confidential"}}
	token := f.messageWithHistory("s1", "t1", 1, "", historyDigestOf(t, msgs))
	ctx, cancel := appTestContext(t)
	defer cancel()

	_, err := f.clients.threads.SendMessage(ctx, appSendRequest(token, &v1.SendMessageRequest{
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

// TestHistoryUnknownLevelRefused proves an unknown message label is refused as
// invalid_argument.
func TestHistoryUnknownLevelRefused(t *testing.T) {
	t.Parallel()
	stored := storedSettings("t1", "s1", 1, labels.Label{Level: "internal"})
	f := newAppSendFixtureWithContext(t, nil, stored, false)
	msgs := []*v1.Message{{Id: "m1", Role: "user", Content: "hi", Label: "secret"}}
	token := f.messageWithHistory("s1", "t1", 1, "", historyDigestOf(t, msgs))
	ctx, cancel := appTestContext(t)
	defer cancel()

	_, err := f.clients.threads.SendMessage(ctx, appSendRequest(token, &v1.SendMessageRequest{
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
