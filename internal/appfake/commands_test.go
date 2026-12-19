package appfake_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"connectrpc.com/connect"

	agentsv1 "github.com/laenenai/agent-runtime/gen/go/app/agents/v1"
	agentsv1connect "github.com/laenenai/agent-runtime/gen/go/app/agents/v1/v1connect"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/appfake"
	"github.com/laenenai/agent-runtime/internal/authn"
)

// verifyControl verifies raw with the runtime's own verifier and fails the test
// on a refusal.
func verifyControl(t *testing.T, r *appauth.Registry, replay authn.ReplayCache, raw string) appauth.ControlCommand {
	t.Helper()
	cmd, err := r.VerifyControl(context.Background(), raw, time.Now(), replay)
	if err != nil {
		t.Fatalf("VerifyControl: %v, want success", err)
	}
	return cmd
}

// TestControlAutoSeq proves Control allocates seq the way the contract scopes
// it: strictly increasing per (issuer, tenant, target) for stop and resume, so
// a resume follows its stop; per (issuer, tenant, thread, mjti) for
// cancel_run, never shared with the thread's stop and resume; and an explicit
// seq (a re-signed decision) keeps its seq with a fresh jti.
func TestControlAutoSeq(t *testing.T) {
	t.Parallel()
	k := appfake.Start(t, appfake.Options{Iss: testIss, DeploymentID: testDeploymentID})
	r := registryFor(t, k)
	replay := authn.NewMemoryReplayCache()
	const tenant = "org_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
	thread := appauth.ControlTarget{Kind: "thread", ID: testThread}

	stop, stopSeq := k.Control(appfake.ControlSpec{Tenant: tenant, Action: "stop", Target: thread, Reason: "paused"})
	resume, resumeSeq := k.Control(appfake.ControlSpec{Tenant: tenant, Action: "resume", Target: thread})
	if stopSeq != 1 || resumeSeq != 2 {
		t.Fatalf("thread stop, resume seq = %d, %d; want 1, 2", stopSeq, resumeSeq)
	}
	gotStop := verifyControl(t, r, replay, stop)
	gotResume := verifyControl(t, r, replay, resume)
	if gotStop.Seq != 1 || gotStop.Action != "stop" || gotStop.Reason != "paused" || gotStop.Target != thread ||
		gotStop.Tenant != tenant || gotStop.Iss != testIss {
		t.Errorf("stop command = %+v", gotStop)
	}
	if gotResume.Seq != 2 || gotResume.Action != "resume" || gotResume.Target != thread {
		t.Errorf("resume command = %+v", gotResume)
	}
	if gotStop.JTI == gotResume.JTI {
		t.Errorf("two commands share jti %q", gotStop.JTI)
	}
	if gotStop.EXP-gotStop.IAT != 300 || gotStop.Decided != gotStop.IAT {
		t.Errorf("stop iat %d exp %d decided %d; want a 300 s life decided at iat", gotStop.IAT, gotStop.EXP, gotStop.Decided)
	}

	// Another target, another tenant: each starts at 1.
	other := appauth.ControlTarget{Kind: "thread", ID: "thr_01JFQ7Z8K3M9X2C4V6B8N0P1R4"}
	if _, seq := k.Control(appfake.ControlSpec{Tenant: tenant, Action: "stop", Target: other, Reason: "x"}); seq != 1 {
		t.Errorf("other thread's first seq = %d, want 1", seq)
	}
	if _, seq := k.Control(appfake.ControlSpec{Tenant: "org_other", Action: "stop", Target: thread, Reason: "x"}); seq != 1 {
		t.Errorf("other tenant's first seq = %d, want 1", seq)
	}

	// cancel_run counts per mjti, apart from the thread's stop and resume.
	cancelA := appauth.ControlTarget{Kind: "thread", ID: testThread, MJTI: "mjti_a"}
	cancelB := appauth.ControlTarget{Kind: "thread", ID: testThread, MJTI: "mjti_b"}
	rawA, seqA := k.Control(appfake.ControlSpec{Tenant: tenant, Action: "cancel_run", Target: cancelA})
	_, seqA2 := k.Control(appfake.ControlSpec{Tenant: tenant, Action: "cancel_run", Target: cancelA})
	_, seqB := k.Control(appfake.ControlSpec{Tenant: tenant, Action: "cancel_run", Target: cancelB})
	if seqA != 1 || seqA2 != 2 || seqB != 1 {
		t.Errorf("cancel seq a, a, b = %d, %d, %d; want 1, 2, 1", seqA, seqA2, seqB)
	}
	if got := verifyControl(t, r, replay, rawA); got.Target != cancelA || got.Action != "cancel_run" || got.Seq != 1 {
		t.Errorf("cancel command = %+v", got)
	}
	if _, seq := k.Control(appfake.ControlSpec{Tenant: tenant, Action: "stop", Target: thread, Reason: "again"}); seq != 3 {
		t.Errorf("thread stop after cancels seq = %d, want 3: cancel_run never shares the thread's seq", seq)
	}

	// A re-signed decision keeps its seq and decided time with a new jti, and
	// the next fresh decision still goes above it.
	decided := time.Now().Add(-time.Minute).Truncate(time.Second)
	first, seq := k.Control(appfake.ControlSpec{Tenant: tenant, Action: "stop", Target: other, Reason: "x", Seq: 7, Decided: decided})
	again, seqAgain := k.Control(appfake.ControlSpec{Tenant: tenant, Action: "stop", Target: other, Reason: "x", Seq: 7, Decided: decided})
	if seq != 7 || seqAgain != 7 {
		t.Fatalf("explicit seq = %d, %d; want 7, 7", seq, seqAgain)
	}
	c1, c2 := verifyControl(t, r, replay, first), verifyControl(t, r, replay, again)
	if c1.JTI == c2.JTI || c1.Decided != decided.Unix() || c2.Decided != decided.Unix() {
		t.Errorf("re-signed commands = %+v, %+v; want same decided, new jti", c1, c2)
	}
	if _, next := k.Control(appfake.ControlSpec{Tenant: tenant, Action: "resume", Target: other}); next != 8 {
		t.Errorf("seq after an explicit 7 = %d, want 8", next)
	}
}

// TestApprovalHelper proves Approval signs a command the runtime's verifier
// accepts, with a fresh jti and a 300 s life on every call, as the app's outbox
// re-signs one decision.
func TestApprovalHelper(t *testing.T) {
	t.Parallel()
	k := appfake.Start(t, appfake.Options{Iss: testIss, DeploymentID: testDeploymentID})
	r := registryFor(t, k)
	replay := authn.NewMemoryReplayCache()
	spec := appfake.ApprovalSpec{
		Tenant:     "org_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
		Thread:     testThread,
		MJTI:       "mjti_1",
		Run:        "run_1",
		Approval:   "aw_1",
		ActionHash: "sha256:" + "ab0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd",
		Approver:   "idn_01JFQ7Z8K3M9X2C4V6B8N0P1R5",
		Decision:   "reject",
	}
	ctx := context.Background()
	one, err := r.VerifyApproval(ctx, k.Approval(spec), time.Now(), replay)
	if err != nil {
		t.Fatalf("VerifyApproval: %v, want success", err)
	}
	two, err := r.VerifyApproval(ctx, k.Approval(spec), time.Now(), replay)
	if err != nil {
		t.Fatalf("VerifyApproval of the re-signed copy: %v, want success", err)
	}
	if one.JTI == two.JTI {
		t.Errorf("re-signed approvals share jti %q", one.JTI)
	}
	want := appauth.ApprovalCommand{
		Iss: testIss, Tenant: spec.Tenant, Thread: spec.Thread, MJTI: spec.MJTI, Run: spec.Run,
		Approval: spec.Approval, ActionHash: spec.ActionHash, Approver: spec.Approver, Decision: "reject",
		JTI: one.JTI, IAT: one.IAT, EXP: one.IAT + 300,
	}
	if one != want {
		t.Errorf("approval = %+v, want %+v", one, want)
	}

	spec.Decision = ""
	approved, err := r.VerifyApproval(ctx, k.Approval(spec), time.Now(), replay)
	if err != nil || approved.Decision != "approve" {
		t.Errorf("default decision = %q, %v; want approve", approved.Decision, err)
	}
}

// TestSignalRecordsTraceHeaders proves the fake's RunSignals endpoint records
// the W3C trace headers of each request, so an end-to-end test can assert that
// no signal delivery carries tracestate.
func TestSignalRecordsTraceHeaders(t *testing.T) {
	t.Parallel()
	k := appfake.Start(t, appfake.Options{Iss: testIss, DeploymentID: testDeploymentID})
	client := agentsv1connect.NewRunSignalsClient(http.DefaultClient, k.Endpoint())
	req := connect.NewRequest(&agentsv1.ReportRunSignalRequest{RunId: "run_1", SignalId: "sg_1", Seq: 1})
	const traceparent = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"
	req.Header().Set("traceparent", traceparent)
	req.Header().Set("tracestate", "vendor=opaque")
	if _, err := client.ReportRunSignal(context.Background(), req); err != nil {
		t.Fatalf("ReportRunSignal: %v", err)
	}
	got := k.Signals("run_1")
	if len(got) != 1 || got[0].Traceparent != traceparent || got[0].Tracestate != "vendor=opaque" {
		t.Fatalf("signals = %+v, want one with the request's trace headers", got)
	}
}
