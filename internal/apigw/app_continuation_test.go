package apigw_test

import (
	"strings"
	"testing"

	"connectrpc.com/connect"

	threadsv1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/threads/v1"
	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/internal/labels"
)

// emptyContinuationDigest is the pinned messages digest of a continuation's
// empty list (README §2.4, conformance vector empty-continuation).
const emptyContinuationDigest = "sha256:f4c58647ca26dc59ce0cd08d2f55ecf9d9cff4cce9b050e98b7f641d3a16b822"

// TestContinuationDevFilesRefused (Kin's Task 13 review) proves a continuation
// that carries dev_files is refused with invalid_argument, exactly as one that
// carries input_files, and starts no run.
func TestContinuationDevFilesRefused(t *testing.T) {
	t.Parallel()
	continuation := &v1.Continuation{PrevRunId: "r0", AppApproval: "compact-app-approval-jws"}

	t.Run("dev files", func(t *testing.T) {
		t.Parallel()
		stored := storedSettings("t1", "s1", 1, labels.Label{Level: "internal"})
		f := newAppSendFixture(t, nil, stored)
		token := f.messageWithDigest("s1", "t1", 1, "", emptyContinuationDigest)
		ctx, cancel := appTestContext(t)
		defer cancel()
		_, err := f.clients.threads.SendMessage(ctx, appSendRequest(token, &v1.SendMessageRequest{
			ThreadId:     "s1",
			Continuation: continuation,
			DevFiles:     []*v1.DevFile{{Name: "a.txt", Content: []byte("x"), Level: "internal"}},
		}))
		if code := connect.CodeOf(err); code != connect.CodeInvalidArgument {
			t.Fatalf("code = %v, want InvalidArgument (err: %v)", code, err)
		}
		if f.sender.started() {
			t.Error("the run started from a continuation with dev files")
		}
	})

	t.Run("input files", func(t *testing.T) {
		t.Parallel()
		stored := storedSettings("t1", "s1", 1, labels.Label{Level: "internal"})
		f := newAppSendFixture(t, nil, stored)
		token := f.messageWithDigest("s1", "t1", 1, "", emptyContinuationDigest)
		ctx, cancel := appTestContext(t)
		defer cancel()
		_, err := f.clients.app.SendMessage(ctx, appThreadRequest(token, &threadsv1.SendMessageRequest{
			ThreadId: "s1",
			Continuation: &threadsv1.Continuation{
				PrevRunId:   "r0",
				AppApproval: "compact-app-approval-jws",
			},
			InputFiles: []*v1.InputFile{{Name: "a.txt", Url: "https://inputs.example/a", Level: "internal"}},
		}))
		if code := connect.CodeOf(err); code != connect.CodeInvalidArgument {
			t.Fatalf("code = %v, want InvalidArgument (err: %v)", code, err)
		}
		if f.sender.started() {
			t.Error("the run started from a continuation with input files")
		}
	})
}

// TestLiteContinuationRefused proves a continuation is refused where no hold
// can exist: an app without the signals and landing capabilities (it can never
// hold, design §9a, §12.1) gets failed_precondition continuation_expired after
// the token and digest are accepted, and the legacy v1 SendMessage path refuses
// a continuation outright. Neither starts a run.
func TestLiteContinuationRefused(t *testing.T) {
	t.Parallel()

	t.Run("app without signals and landing", func(t *testing.T) {
		t.Parallel()
		stored := storedSettings("t1", "s1", 1, labels.Label{Level: "internal"})
		f := newAppSendFixture(t, nil, stored)
		token := f.messageWithDigest("s1", "t1", 1, "", emptyContinuationDigest)
		ctx, cancel := appTestContext(t)
		defer cancel()
		_, err := f.clients.app.SendMessage(ctx, appThreadRequest(token, &threadsv1.SendMessageRequest{
			ThreadId: "s1",
			Continuation: &threadsv1.Continuation{
				PrevRunId:   "r0",
				AppApproval: "compact-app-approval-jws",
			},
		}))
		if code := connect.CodeOf(err); code != connect.CodeFailedPrecondition {
			t.Fatalf("code = %v, want FailedPrecondition (err: %v)", code, err)
		}
		if !strings.Contains(err.Error(), "continuation_expired") {
			t.Errorf("error = %v, want continuation_expired", err)
		}
		if f.sender.started() {
			t.Error("the run started from a continuation of an app that cannot hold")
		}
	})

	t.Run("legacy v1 path", func(t *testing.T) {
		t.Parallel()
		stored := storedSettings("t1", "s1", 1, labels.Label{Level: "internal"})
		f := newAppSendFixture(t, nil, stored)
		token := f.messageWithDigest("s1", "t1", 1, "", emptyContinuationDigest)
		ctx, cancel := appTestContext(t)
		defer cancel()
		_, err := f.clients.threads.SendMessage(ctx, appSendRequest(token, &v1.SendMessageRequest{
			ThreadId:     "s1",
			Continuation: &v1.Continuation{PrevRunId: "r0", AppApproval: "compact-app-approval-jws"},
		}))
		if code := connect.CodeOf(err); code != connect.CodeUnimplemented {
			t.Fatalf("code = %v, want Unimplemented (err: %v)", code, err)
		}
		if f.sender.started() {
			t.Error("the run started from a continuation on the legacy path")
		}
	})
}
