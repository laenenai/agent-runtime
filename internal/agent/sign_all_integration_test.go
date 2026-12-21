package agent_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/approvalstate"
	"github.com/laenenai/agent-runtime/internal/callerauth"
	"github.com/laenenai/agent-runtime/internal/callerauth/callerauthtest"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// R3 Task 16g: every handler Restate exposes as public is a gate that
// requires a signed caller. These tests cover the gates the task adds: the
// RunGate in front of Run/Cancel and Run/Abandon, the ThreadGate reads, and
// ApprovalDeliveryGate. Each refuses an unsigned call and a call signed by a
// caller not listed for it, before anything changes, and serves the genuine
// caller.

// invocationCount counts the Restate invocations of service/handler on key.
func invocationCount(t *testing.T, ing restatex.Ingress, service, handler, key string) int {
	t.Helper()
	return len(testenv.RestateQuery(t, ing, fmt.Sprintf(
		"SELECT id FROM sys_invocation WHERE target_service_name = '%s' AND target_handler_name = '%s' AND target_service_key = '%s'",
		service, handler, key)))
}

// signedAs is a copy of ing signed by role, or unsigned for an empty role.
func signedAs(ing *restatex.Ingress, role callerauth.Role) *restatex.Ingress {
	c := *ing
	c.Caller = nil
	if role != "" {
		c.Caller = callerauthtest.Signer(role)
	}
	return &c
}

// TestRunGateAbandonRequiresSignedCaller (R3 Task 16g): Run/Abandon is
// ingress-private; the sweep reaches it through RunGate/Abandon as
// runtime-internal. For a run that is eligible (past its maximum end plus
// the grace), an unsigned call, an apigw or bridge call, and a
// runtime-internal token for another run are refused with the opaque 403,
// before any Run/Abandon invocation exists and with the run record
// unchanged. The genuine runtime-internal call abandons the run.
func TestRunGateAbandonRequiresSignedCaller(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w, _, _, started, open := blockedRunWorld(t)
	defer open()
	runID := w.start(w.newMJTI())
	<-started
	t.Cleanup(agent.SetStuckRunGraceForTest(-time.Hour))

	runs, err := w.js.KeyValue(w.ctx, runrecord.BucketRuns)
	if err != nil {
		t.Fatalf("runs bucket: %v", err)
	}
	before, err := runs.Get(w.ctx, w.tk.String()+"."+runID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	key := "abandon:" + runID + ":guessable"
	for _, role := range []callerauth.Role{"", callerauth.RoleAPIGW, callerauth.RoleBridge} {
		var won bool
		requireCallerRefused(t, "RunGate/Abandon as "+string(role), agent.CallRunAbandon(w.ctx, signedAs(w.ing, role), runID, key+string(role), &won))
	}
	// A runtime-internal token that names another run (I2).
	rt := callerauthtest.Signer(callerauth.RoleRuntimeInternal)
	body := gateBody(t, agent.GateRunInput{RunID: runID})
	tok, err := rt.SignAt(time.Now(), agent.RunGateAbandonAudience, "run-other", body)
	if err != nil {
		t.Fatal(err)
	}
	if got := postGate(w.ctx, t, *w.ing, agent.RunGateServiceName, "Abandon", body, tok); got != http.StatusForbidden {
		t.Errorf("RunGate/Abandon with a token for another run: status %d, want 403", got)
	}

	// Fail-before mutation: nothing reached the run.
	if n := invocationCount(t, *w.ing, "Run", "Abandon", runID); n != 0 {
		t.Fatalf("refused calls started %d Run/Abandon invocations", n)
	}
	after, err := runs.Get(w.ctx, w.tk.String()+"."+runID)
	if err != nil || after.Revision() != before.Revision() {
		t.Fatalf("record revision %d -> %v (%v); want unchanged", before.Revision(), after, err)
	}
	if rec := w.runRecord(t, runID); rec.State != runrecord.StateRunning || rec.Abandoned {
		t.Fatalf("run record = %q abandoned=%v, want running", rec.State, rec.Abandoned)
	}

	// The genuine sweep path.
	var won bool
	if err := agent.CallRunAbandon(w.ctx, w.wf.Ingress.(*restatex.Ingress), runID, "abandon:"+runID+":genuine", &won); err != nil || !won {
		t.Fatalf("genuine RunGate/Abandon = %v, %v; want won", won, err)
	}
	requireAbandonedRecord(t, w, runID)
}

// TestRunGateCancelRequiresSignedCaller (R3 Task 16g): Run/Cancel is
// ingress-private; the gateway (CancelRun) and the in-flight stopper reach it
// through RunGate/Cancel. An unsigned or bridge-signed call and a token for
// another run are refused before any Run/Cancel invocation; the genuine
// callers reach the run.
func TestRunGateCancelRequiresSignedCaller(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w, _, _, started, open := blockedRunWorld(t)
	defer open()
	runID := w.start(w.newMJTI())
	<-started

	for _, role := range []callerauth.Role{"", callerauth.RoleBridge} {
		requireCallerRefused(t, "RunGate/Cancel as "+string(role), agent.CallRunCancel(w.ctx, signedAs(w.ing, role), w.tk, runID))
	}
	body := gateBody(t, agent.GateRunCancelInput{TenantKey: w.tk, RunID: runID})
	apigw := callerauthtest.Signer(callerauth.RoleAPIGW)
	for name, tc := range map[string]struct{ aud, key string }{
		"a token for another run":            {agent.RunGateCancelAudience, "run-other"},
		"a token naming no run":              {agent.RunGateCancelAudience, ""},
		"a token for RunGate/Abandon":        {agent.RunGateAbandonAudience, runID},
		"a token for the private Run/Cancel": {"Run/Cancel", runID},
	} {
		tok, err := apigw.SignAt(time.Now(), tc.aud, tc.key, body)
		if err != nil {
			t.Fatal(err)
		}
		if got := postGate(w.ctx, t, *w.ing, agent.RunGateServiceName, "Cancel", body, tok); got != http.StatusForbidden {
			t.Errorf("RunGate/Cancel with %s: status %d, want 403", name, got)
		}
	}
	if n := invocationCount(t, *w.ing, "Run", "Cancel", runID); n != 0 {
		t.Fatalf("refused calls started %d Run/Cancel invocations", n)
	}
	if rec := w.runRecord(t, runID); rec.State != runrecord.StateRunning {
		t.Fatalf("run record = %q after refused cancels, want running", rec.State)
	}

	// The genuine callers: the in-flight stopper (runtime-internal) and the
	// gateway (apigw).
	if err := agent.CallRunCancel(w.ctx, w.wf.Ingress.(*restatex.Ingress), w.tk, runID); err != nil {
		t.Fatalf("runtime-internal RunGate/Cancel: %v", err)
	}
	if err := agent.CallRunCancel(w.ctx, w.ing, w.tk, runID); err != nil {
		t.Fatalf("apigw RunGate/Cancel: %v", err)
	}
	if n := invocationCount(t, *w.ing, "Run", "Cancel", runID); n != 2 {
		t.Fatalf("genuine cancels started %d Run/Cancel invocations, want 2", n)
	}
	open()
	deadline := time.Now().Add(time.Minute)
	for w.runRecord(t, runID).State == runrecord.StateRunning {
		if time.Now().After(deadline) {
			t.Fatal("the run never stopped after the genuine cancel")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// TestRunGateCancelBindsTenant (R3 Task 16g, Kin): RunGate/Cancel carries the
// tenant key the caller holds the run under, bound by the token's body hash.
// A genuine apigw cancel that names another tenant for this run id is refused
// by Run/Cancel (404, the answer for an absent run) and changes nothing; a
// token signed for (this tenant, run) is refused when replayed over a body
// naming another tenant (403); a zero tenant key is refused. The run then
// finishes normally, never cancelled.
func TestRunGateCancelBindsTenant(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w, _, _, started, open := blockedRunWorld(t)
	defer open()
	runID := w.start(w.newMJTI())
	<-started
	other := testTenantKey("tenant-b")
	if other == w.tk {
		t.Fatal("the other tenant key equals the run's")
	}

	// Another tenant's key, genuinely signed: Run/Cancel refuses it.
	err := agent.CallRunCancel(w.ctx, w.ing, other, runID)
	var httpErr *restatex.HTTPError
	if !errors.As(err, &httpErr) || httpErr.Status != http.StatusNotFound {
		t.Fatalf("apigw RunGate/Cancel naming another tenant = %v, want 404", err)
	}
	for _, role := range []callerauth.Role{callerauth.RoleAPIGW, callerauth.RoleRuntimeInternal} {
		if err := agent.CallRunCancel(w.ctx, signedAs(w.ing, role), tenancy.Key{}, runID); err == nil {
			t.Fatalf("%s RunGate/Cancel with no tenant key succeeded", role)
		}
	}
	// A token for (this tenant, run) replayed over (another tenant, run).
	apigw := callerauthtest.Signer(callerauth.RoleAPIGW)
	signed := gateBody(t, agent.GateRunCancelInput{TenantKey: w.tk, RunID: runID})
	tok, err := apigw.SignAt(time.Now(), agent.RunGateCancelAudience, runID, signed)
	if err != nil {
		t.Fatal(err)
	}
	replayed := gateBody(t, agent.GateRunCancelInput{TenantKey: other, RunID: runID})
	if got := postGate(w.ctx, t, *w.ing, agent.RunGateServiceName, "Cancel", replayed, tok); got != http.StatusForbidden {
		t.Errorf("a (tenant A, run) token over a (tenant B, run) body: status %d, want 403", got)
	}

	// Nothing changed: the run runs on and finishes without a cancel.
	open()
	deadline := time.Now().Add(time.Minute)
	for w.runRecord(t, runID).State == runrecord.StateRunning {
		if time.Now().After(deadline) {
			t.Fatal("the run never finished")
		}
		time.Sleep(100 * time.Millisecond)
	}
	if rec := w.runRecord(t, runID); rec.State == runrecord.StateCancelled {
		t.Fatalf("run record = %q/%q after refused cancels, want not cancelled", rec.State, rec.StopReason)
	}
}

// postGate posts body to service/handler with an optional caller token and
// returns the HTTP status.
func postGate(ctx context.Context, t *testing.T, ing restatex.Ingress, service, handler string, body []byte, token string) int {
	t.Helper()
	w := &gateWorld{ing: ing}
	return w.postTo(ctx, t, service, handler, body, token)
}

// TestThreadReadsRequireSignedCaller (R3 Task 16g): Thread/Capabilities,
// Thread/Settings and ThreadIndex/Owner are ingress-private; the gateway
// reads them through ThreadGate. Unsigned, runtime-internal, bridge,
// other-key, other-handler and other-body calls are refused with the opaque
// 403; the genuine apigw reads answer.
func TestThreadReadsRequireSignedCaller(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	w := newGateWorld(t)
	s := gateSettings("victim", "th-1", 1)
	internalID := appauth.InternalThreadID(s.Iss, s.Thread)
	threadKey := agent.ThreadKey(tenancy.KeyFor(s.Iss, s.Tenant), internalID)
	otherID := appauth.InternalThreadID(s.Iss, "th-2")
	otherThreadKey := agent.ThreadKey(tenancy.KeyFor(s.Iss, s.Tenant), otherID)
	caps := map[appauth.Capability]appauth.Endpoint{appauth.Capability("signals"): {URL: "https://app.example/signals"}}
	owner := agent.ThreadOwner{Tenant: s.Tenant, Thread: s.Thread}
	var claimed agent.ThreadOwner
	if err := agent.CallClaim(ctx, &w.ing, internalID, owner, &claimed); err != nil {
		t.Fatalf("Claim: %v", err)
	}
	var put agent.PutResult
	if err := agent.CallCreateThread(ctx, &w.ing, threadKey, agent.CreateThreadInput{Settings: s, Capabilities: caps}, &put); err != nil {
		t.Fatalf("CreateThread: %v", err)
	}

	unsigned := signedAs(&w.ing, "")
	var gotCaps map[appauth.Capability]appauth.Endpoint
	var gotSettings appauth.Settings
	var gotOwner agent.ThreadOwner
	// The private handlers: refused by the ingress, signed or not.
	for _, c := range []*restatex.Ingress{unsigned, &w.ing} {
		requireIngressRefused(t, "Thread/Capabilities", c.Call(ctx, "Thread", threadKey, "Capabilities", nil, &gotCaps))
		requireIngressRefused(t, "Thread/Settings", c.Call(ctx, "Thread", threadKey, "Settings", nil, &gotSettings))
		requireIngressRefused(t, "ThreadIndex/Owner", c.Call(ctx, "ThreadIndex", internalID, "Owner", nil, &gotOwner))
	}
	// The gate, unsigned or signed by a caller that is not apigw.
	for _, role := range []callerauth.Role{"", callerauth.RoleRuntimeInternal, callerauth.RoleBridge} {
		c := signedAs(&w.ing, role)
		requireCallerRefused(t, "ThreadGate/Capabilities as "+string(role), agent.CallCapabilities(ctx, c, threadKey, &gotCaps))
		requireCallerRefused(t, "ThreadGate/Settings as "+string(role), agent.CallSettings(ctx, c, threadKey, &gotSettings))
		requireCallerRefused(t, "ThreadGate/Owner as "+string(role), agent.CallOwner(ctx, c, internalID, &gotOwner))
	}
	matrix := []struct {
		handler, aud, key, otherKey string
		body, otherBody             []byte
	}{
		{
			"Capabilities", agent.ThreadGateCapabilitiesAudience, threadKey, otherThreadKey,
			gateBody(t, agent.GateThreadInput{ThreadKey: threadKey}), gateBody(t, agent.GateThreadInput{ThreadKey: otherThreadKey}),
		},
		{
			"Settings", agent.ThreadGateSettingsAudience, threadKey, otherThreadKey,
			gateBody(t, agent.GateThreadInput{ThreadKey: threadKey}), gateBody(t, agent.GateThreadInput{ThreadKey: otherThreadKey}),
		},
		{
			"Owner", agent.ThreadGateOwnerAudience, internalID, otherID,
			gateBody(t, agent.GateOwnerInput{ThreadID: internalID}), gateBody(t, agent.GateOwnerInput{ThreadID: otherID}),
		},
	}
	for _, m := range matrix {
		for name, tok := range signedRefusals(t, m.aud, m.key, m.otherKey, m.body, m.otherBody) {
			if got := w.post(ctx, t, m.handler, m.body, tok); got != http.StatusForbidden {
				t.Errorf("ThreadGate/%s with %s: status %d, want 403", m.handler, name, got)
			}
		}
	}

	// The genuine gateway reads.
	if err := agent.CallCapabilities(ctx, &w.ing, threadKey, &gotCaps); err != nil || gotCaps[appauth.Capability("signals")].URL != caps[appauth.Capability("signals")].URL {
		t.Fatalf("genuine ThreadGate/Capabilities = %v, %v", gotCaps, err)
	}
	if err := agent.CallSettings(ctx, &w.ing, threadKey, &gotSettings); err != nil || gotSettings.Version != 1 || gotSettings.Tenant != s.Tenant {
		t.Fatalf("genuine ThreadGate/Settings = %+v, %v", gotSettings, err)
	}
	if err := agent.CallOwner(ctx, &w.ing, internalID, &gotOwner); err != nil || gotOwner != owner {
		t.Fatalf("genuine ThreadGate/Owner = %+v, %v; want %+v", gotOwner, err, owner)
	}
}

// recordingResolver records every awakeable ApprovalDelivery resolves.
type recordingResolver struct {
	mu  sync.Mutex
	ids []string
}

func (r *recordingResolver) ResolveAwakeable(_ context.Context, id string, _ any) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ids = append(r.ids, id)
	return nil
}

func (r *recordingResolver) resolved() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.ids...)
}

// TestApprovalDeliveryRequiresSignedCaller (R3 Task 16g): ApprovalDelivery/
// Deliver is ingress-private; the gateway reaches it through the signed
// ApprovalDeliveryGate/Deliver, with no idempotency key. Someone at the
// ingress who squats the old, predictable key (the approval key) with an
// unsigned call gets a refusal cached under that key, and the genuine
// delivery still lands. Unsigned, runtime-internal and bridge calls wake
// nothing.
func TestApprovalDeliveryRequiresSignedCaller(t *testing.T) {
	if testing.Short() {
		t.Skip("needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	approvals, err := approvalstate.Open(ctx, js)
	if err != nil {
		t.Fatalf("approvalstate.Open: %v", err)
	}
	resolver := &recordingResolver{}
	ing := testenv.RestateEndpoint(t,
		agent.ApprovalDeliveryDefinition(&agent.ApprovalDelivery{Approvals: approvals, Resolver: resolver}),
		approvalGate(),
	)
	approvalKey, err := approvalstate.Key(testTenantKey("t1"), "run-1", "ap-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := approvals.Create(ctx, approvalKey, "run:run-1", "hash-1"); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if won, _, err := approvals.Transition(ctx, approvalKey,
		approvalstate.Record{State: approvalstate.StatePending},
		approvalstate.Record{State: approvalstate.StateDecided, Decision: "approve", Approver: "idn_1", Author: "approve:jti-1", ActionHash: "hash-1"},
	); err != nil || !won {
		t.Fatalf("decide: %v, %v", won, err)
	}

	unsigned := signedAs(&ing, "")
	// The private handler: refused by the ingress, under the old key too.
	requireIngressRefused(t, "unsigned ApprovalDelivery/Deliver", unsigned.CallIdempotent(ctx, "ApprovalDelivery", "", "Deliver", approvalKey, approvalKey, nil))
	requireIngressRefused(t, "apigw ApprovalDelivery/Deliver", ing.CallIdempotent(ctx, "ApprovalDelivery", "", "Deliver", approvalKey, approvalKey, nil))
	// Squat the old-format key on the gate: the refusal is cached under it.
	in := agent.GateDeliverInput{ApprovalKey: approvalKey}
	requireCallerRefused(t, "squatted unsigned ApprovalDeliveryGate/Deliver",
		unsigned.CallIdempotent(ctx, agent.ApprovalDeliveryGateServiceName, "", "Deliver", approvalKey, in, nil))
	if err := unsigned.SendIdempotent(ctx, agent.ApprovalDeliveryGateServiceName, "", "Deliver", approvalKey, in); err != nil {
		t.Fatalf("squatting send: %v", err)
	}
	for _, role := range []callerauth.Role{"", callerauth.RoleRuntimeInternal, callerauth.RoleBridge} {
		requireCallerRefused(t, "ApprovalDeliveryGate/Deliver as "+string(role), agent.CallApprovalDelivery(ctx, signedAs(&ing, role), approvalKey))
	}
	time.Sleep(time.Second)
	if got := resolver.resolved(); len(got) != 0 {
		t.Fatalf("refused deliveries resolved %v", got)
	}

	// The genuine gateway delivery lands despite the squatted key.
	if err := agent.CallApprovalDelivery(ctx, &ing, approvalKey); err != nil {
		t.Fatalf("genuine ApprovalDeliveryGate/Deliver: %v", err)
	}
	waitFor(t, "the genuine delivery to resolve the run's awakeable", func() bool { return len(resolver.resolved()) == 1 })
	if got := resolver.resolved(); got[0] != "ap-1" {
		t.Fatalf("delivery resolved %v, want the approval's awakeable", got)
	}
	// A malformed approval key is refused after the caller check.
	err = agent.CallApprovalDelivery(ctx, &ing, "not a key")
	var httpErr *restatex.HTTPError
	if err == nil || !errors.As(err, &httpErr) || httpErr.Status == http.StatusForbidden {
		t.Fatalf("delivery of a malformed key = %v, want a non-403 refusal", err)
	}
}
