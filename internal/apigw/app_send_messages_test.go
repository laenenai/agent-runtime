package apigw_test

import (
	"reflect"
	"strings"
	"testing"

	"connectrpc.com/connect"

	threadsv1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/threads/v1"
	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/internal/labels"
)

// TestAppSendMessageStartsRun proves a valid app message token and one message
// start a run through the threads.v1 SendMessage RPC, and the response names it.
func TestAppSendMessageStartsRun(t *testing.T) {
	t.Parallel()
	stored := storedSettings("t1", "s1", 1, labels.Label{Level: "internal"})
	f := newAppSendFixture(t, nil, stored)
	token := f.message("s1", "t1", 1, "", userMessages("hi")...)
	ctx, cancel := appTestContext(t)
	defer cancel()

	res, err := f.clients.app.SendMessage(ctx, appThreadRequest(token, &threadsv1.SendMessageRequest{
		ThreadId: "s1",
		Messages: userMessages("hi"),
	}))
	if err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	if got := res.Msg.GetRunId(); got != "r1" {
		t.Fatalf("run id = %q, want r1", got)
	}
	if !f.sender.started() {
		t.Fatal("the run was not started")
	}
	sent := f.sender.sentInput()
	if len(sent.Messages) != 1 || sent.Messages[0].Content != "hi" {
		t.Errorf("run messages = %+v, want one message hi", sent.Messages)
	}
}

// TestMessagesDigestSingleNewMessage (HIS-2) proves that for an app with
// context the vector single-new-message digest is accepted over exactly one new
// message, while a request carrying earlier messages is refused.
func TestMessagesDigestSingleNewMessage(t *testing.T) {
	t.Parallel()
	const singleNewMessage = "sha256:2a02f3b19b7b122931bffe846048ada2911d462ff8e5136283f662d40c2b9a75"
	msg := &v1.Message{Id: "m7", Role: "user", Content: "And the conclusion?", Label: "confidential"}
	if got := messagesDigestOf(t, []*v1.Message{msg}); got != singleNewMessage {
		t.Fatalf("messagesDigestOf(single-new-message) = %s, want %s", got, singleNewMessage)
	}

	t.Run("one message", func(t *testing.T) {
		t.Parallel()
		stored := storedSettings("t1", "s1", 1, labels.Label{Level: "confidential"})
		f := newAppSendFixture(t, nil, stored)
		token := f.messageWithDigest("s1", "t1", 1, "", singleNewMessage)
		ctx, cancel := appTestContext(t)
		defer cancel()

		res, err := f.clients.app.SendMessage(ctx, appThreadRequest(token, &threadsv1.SendMessageRequest{
			ThreadId: "s1",
			Messages: []*v1.Message{msg},
		}))
		if err != nil {
			t.Fatalf("SendMessage: %v", err)
		}
		if got := res.Msg.GetRunId(); got != "r1" {
			t.Fatalf("run id = %q, want r1", got)
		}
		if !f.sender.started() {
			t.Error("the run was not started")
		}
	})

	t.Run("two messages", func(t *testing.T) {
		t.Parallel()
		stored := storedSettings("t1", "s1", 1, labels.Label{Level: "confidential"})
		f := newAppSendFixture(t, nil, stored)
		msgs := []*v1.Message{
			{Id: "m1", Role: "user", Content: "earlier", Label: "confidential"},
			msg,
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
			t.Error("the run started with two messages for an app with context")
		}
	})
}

// TestContinuationSignsEmptyList (HIS-5) proves a continuation is checked
// against the pinned empty-list digest: the empty-continuation digest passes
// the message checks and reaches the continuation path (which refuses this
// fixture's app, which cannot hold, with continuation_expired), while any
// other digest is refused as unauthenticated.
func TestContinuationSignsEmptyList(t *testing.T) {
	t.Parallel()
	const emptyContinuation = "sha256:f4c58647ca26dc59ce0cd08d2f55ecf9d9cff4cce9b050e98b7f641d3a16b822"
	if got := messagesDigestOf(t, nil); got != emptyContinuation {
		t.Fatalf("messagesDigestOf(nil) = %s, want %s", got, emptyContinuation)
	}
	continuation := &threadsv1.Continuation{
		PrevRunId:   "r0",
		AppApproval: "compact-app-approval-jws",
	}

	t.Run("empty-continuation digest", func(t *testing.T) {
		t.Parallel()
		stored := storedSettings("t1", "s1", 1, labels.Label{Level: "internal"})
		f := newAppSendFixture(t, nil, stored)
		token := f.messageWithDigest("s1", "t1", 1, "", emptyContinuation)
		ctx, cancel := appTestContext(t)
		defer cancel()

		_, err := f.clients.app.SendMessage(ctx, appThreadRequest(token, &threadsv1.SendMessageRequest{
			ThreadId:     "s1",
			Continuation: continuation,
		}))
		if code := connect.CodeOf(err); code != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "continuation_expired") {
			t.Fatalf("code = %v, want FailedPrecondition continuation_expired after the digest was accepted (err: %v)", code, err)
		}
		if f.sender.started() {
			t.Error("the run started from a continuation")
		}
	})

	t.Run("other digest", func(t *testing.T) {
		t.Parallel()
		stored := storedSettings("t1", "s1", 1, labels.Label{Level: "internal"})
		f := newAppSendFixture(t, nil, stored)
		token := f.messageWithDigest("s1", "t1", 1, "", "sha256:"+strings.Repeat("a", 64))
		ctx, cancel := appTestContext(t)
		defer cancel()

		_, err := f.clients.app.SendMessage(ctx, appThreadRequest(token, &threadsv1.SendMessageRequest{
			ThreadId:     "s1",
			Continuation: continuation,
		}))
		if code := connect.CodeOf(err); code != connect.CodeUnauthenticated {
			t.Fatalf("code = %v, want Unauthenticated (err: %v)", code, err)
		}
		if f.sender.started() {
			t.Error("the run started with a non-empty-continuation digest")
		}
	})
}

// TestAppSendMessageNoModelNoDevFiles proves the threads.v1 request type has no
// model, dev files or sandbox timeout fields, and the run receives the signed
// thread settings (including the model policy) rather than a request model.
func TestAppSendMessageNoModelNoDevFiles(t *testing.T) {
	t.Parallel()
	reqType := reflect.TypeOf(threadsv1.SendMessageRequest{})
	for _, forbidden := range []string{"Model", "DevFiles", "SandboxIdleTimeoutSec"} {
		if _, ok := reqType.FieldByName(forbidden); ok {
			t.Errorf("SendMessageRequest has field %s; the app path carries none", forbidden)
		}
	}

	stored := storedSettings("t1", "s1", 1, labels.Label{Level: "internal"})
	f := newAppSendFixture(t, nil, stored)
	token := f.message("s1", "t1", 1, "", userMessages("hi")...)
	ctx, cancel := appTestContext(t)
	defer cancel()

	if _, err := f.clients.app.SendMessage(ctx, appThreadRequest(token, &threadsv1.SendMessageRequest{
		ThreadId: "s1",
		Messages: userMessages("hi"),
	})); err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	sent := f.sender.sentInput()
	if sent.Model != "" {
		t.Errorf("run model = %q, want none on the request; the runtime chooses it", sent.Model)
	}
	if sent.IdleTimeout != 0 {
		t.Errorf("run idle timeout = %v, want none on the app path", sent.IdleTimeout)
	}
	if len(sent.Files) != 0 {
		t.Errorf("run files = %d, want none on the app path", len(sent.Files))
	}
	if !reflect.DeepEqual(sent.StartedSettings.ModelPolicy, stored.ModelPolicy) {
		t.Errorf("started model policy = %+v, want the signed settings' %+v",
			sent.StartedSettings.ModelPolicy, stored.ModelPolicy)
	}
}
