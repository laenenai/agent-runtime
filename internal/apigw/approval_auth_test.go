package apigw_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/nats-io/nats.go/jetstream"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/internal/apigw"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/authn/authtest"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// publishRunStarted publishes the RUN_STARTED event with the run's owner and
// space, which is what the gateway reads before letting anyone answer an
// approval. The runtime's own payload carries these fields.
func publishRunStarted(t *testing.T, js jetstream.JetStream, tenant, runID, user, space string) {
	t.Helper()
	payload, err := json.Marshal(struct {
		User  string `json:"user"`
		Space string `json:"space"`
	}{User: user, Space: space})
	if err != nil {
		t.Fatalf("encode RUN_STARTED: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := events.NewPublisher(js).Publish(ctx, events.Event{
		TenantKey: tenancy.KeyFor(authtest.DefaultIssuer, tenant),
		RunID:     runID,
		Type:      events.RunStarted,
		Payload:   payload,
	}); err != nil {
		t.Fatalf("publish RUN_STARTED: %v", err)
	}
}

// publishPendingApproval publishes the approval.requested event a non-destructive
// approval is read from, bound to its canonical arguments.
func publishPendingApproval(t *testing.T, js jetstream.JetStream, tenant, runID, approvalID string) {
	t.Helper()
	args := json.RawMessage(`{"title":"test"}`)
	sum := sha256.Sum256(args)
	payload, err := json.Marshal(struct {
		Name       string          `json:"name"`
		ApprovalID string          `json:"approval_id"`
		Tool       string          `json:"tool"`
		Level      string          `json:"level"`
		Arguments  json.RawMessage `json:"arguments"`
		Args       json.RawMessage `json:"args"`
		ArgsSHA256 string          `json:"args_sha256"`
		TimeoutSec int             `json:"timeout_sec"`
	}{
		Name:       "approval.requested",
		ApprovalID: approvalID,
		Tool:       "write_note",
		Level:      "single",
		Arguments:  args,
		Args:       args,
		ArgsSHA256: hex.EncodeToString(sum[:]),
		TimeoutSec: 600,
	})
	if err != nil {
		t.Fatalf("encode approval.requested: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := events.NewPublisher(js).Publish(ctx, events.Event{
		TenantKey: tenancy.KeyFor(authtest.DefaultIssuer, tenant),
		RunID:     runID,
		Type:      events.Custom,
		Payload:   payload,
	}); err != nil {
		t.Fatalf("publish approval.requested: %v", err)
	}
}

// TestApproveRoleDoesNotBypassSignedCommand proves the removed role-based
// approval path stays closed: an approver-role run token without app_approval
// is unauthenticated and never resolves the awakeable.
func TestApproveRoleDoesNotBypassSignedCommand(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	fs := &fakeSender{}
	c := newClients(t, apigw.Config{DevAuth: true}, js, fs)
	publishRunStarted(t, js, "t1", "r1", "u1", "sp1")
	publishPendingApproval(t, js, "t1", "r1", "aw1")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	raw := mintToken(t, authn.RunClaims{
		Subject: "u2",
		Tenant:  "t1",
		Space:   "sp1",
		Thread:  "s1",
		Roles:   []string{"approver"},
	}, authtest.Options{})
	_, err := c.runs.Approve(ctx, withBearer(connect.NewRequest(&v1.ApproveRequest{
		RunId:      "r1",
		ApprovalId: "aw1",
		Approved:   true,
	}), raw))
	if code := connect.CodeOf(err); code != connect.CodeUnauthenticated {
		t.Fatalf("code = %v, want Unauthenticated (err: %v)", code, err)
	}
	if _, _, resolves := fs.resolved(); resolves != 0 {
		t.Errorf("resolve calls = %d, want 0", resolves)
	}
}

// TestApproveOtherUserWithoutRoleRefused proves a caller without the approver
// role is likewise refused when it carries no signed command, and never
// resolves the awakeable.
func TestApproveOtherUserWithoutRoleRefused(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	fs := &fakeSender{}
	c := newClients(t, apigw.Config{DevAuth: true}, js, fs)
	publishRunStarted(t, js, "t1", "r1", "u1", "sp1")
	publishPendingApproval(t, js, "t1", "r1", "aw1")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	raw := mintToken(t, authn.RunClaims{
		Subject: "u3",
		Tenant:  "t1",
		Space:   "sp1",
		Thread:  "s1",
		Roles:   []string{"member"},
	}, authtest.Options{})
	_, err := c.runs.Approve(ctx, withBearer(connect.NewRequest(&v1.ApproveRequest{
		RunId:      "r1",
		ApprovalId: "aw1",
		Approved:   false,
	}), raw))
	if code := connect.CodeOf(err); code != connect.CodeUnauthenticated {
		t.Fatalf("code = %v, want Unauthenticated (err: %v)", code, err)
	}
	if _, _, resolves := fs.resolved(); resolves != 0 {
		t.Errorf("resolve calls = %d, want 0", resolves)
	}
}
