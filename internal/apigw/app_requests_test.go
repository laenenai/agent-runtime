package apigw_test

import (
	"context"
	"testing"
	"time"

	"connectrpc.com/connect"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/internal/apigw"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// TestAppApplyControlMalformedCommandRefused proves ApplyAppControl refuses
// an unverifiable control command with unauthenticated, even for an
// authenticated caller.
func TestAppApplyControlMalformedCommandRefused(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	c := newControlClient(t, apigw.Config{DevAuth: true}, js)
	ctx := controlTestContext(t)

	_, err := c.ApplyAppControl(ctx, controlRequest(&v1.ApplyAppControlRequest{
		Command: "compact-app-control-jws",
	}, "platform_admin", "t1", "u1"))
	if code := connect.CodeOf(err); code != connect.CodeUnauthenticated {
		t.Fatalf("code = %v, want Unauthenticated (err: %v)", code, err)
	}
}

// TestAppApproveMalformedCommandRefused proves an Approve carrying an
// unverifiable app_approval command is refused with unauthenticated and never
// reaches the run.
func TestAppApproveMalformedCommandRefused(t *testing.T) {
	t.Parallel()
	fs := &fakeSender{}
	c := newClients(t, apigw.Config{DevAuth: true}, nil, fs)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	_, err := c.runs.Approve(ctx, withBearer(connect.NewRequest(&v1.ApproveRequest{
		RunId:       "r1",
		ApprovalId:  "aw1",
		Approved:    true,
		AppApproval: "compact-app-approval-jws",
	}), tokenFor(t, "t1", "s1")))
	if code := connect.CodeOf(err); code != connect.CodeUnauthenticated {
		t.Fatalf("code = %v, want Unauthenticated (err: %v)", code, err)
	}
	if _, _, resolves := fs.resolved(); resolves != 0 {
		t.Errorf("resolve calls = %d, want 0", resolves)
	}
}

// TestAppSendContinuationUnimplemented proves SendMessage refuses a
// continuation until the approval-continuation path lands, and starts no run.
func TestAppSendContinuationUnimplemented(t *testing.T) {
	t.Parallel()
	fs := &fakeSender{runID: "r1"}
	c := newClients(t, apigw.Config{DevAuth: true}, nil, fs)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	_, err := c.threads.SendMessage(ctx, withBearer(connect.NewRequest(&v1.SendMessageRequest{
		ThreadId: "s1",
		Continuation: &v1.Continuation{
			PrevRunId:   "r0",
			AppApproval: "compact-app-approval-jws",
		},
	}), tokenFor(t, "t1", "s1")))
	if code := connect.CodeOf(err); code != connect.CodeUnimplemented {
		t.Fatalf("code = %v, want Unimplemented (err: %v)", code, err)
	}
	if sent := fs.snapshot(); sent.handler != "" {
		t.Errorf("SendMessage reached handler %q, want no run started", sent.handler)
	}
}
