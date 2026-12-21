package runsignals_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/approvalstate"
	"github.com/laenenai/agent-runtime/internal/callerauth"
	"github.com/laenenai/agent-runtime/internal/callerauth/callerauthtest"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/runsignals"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// callerWorld is one RunSignals object behind a real Restate ingress, with a
// pending approval to move.
type callerWorld struct {
	ing         restatex.Ingress
	approvals   *approvalstate.Store
	objKey      string
	approvalKey string
	clock       *atomic.Int64
}

func newCallerWorld(t *testing.T) *callerWorld {
	t.Helper()
	if testing.Short() {
		t.Skip("needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	approvals, err := approvalstate.Open(ctx, js)
	if err != nil {
		t.Fatalf("approvalstate.Open: %v", err)
	}
	clock := &atomic.Int64{}
	verifier := callerauthtest.Verifier()
	verifier.Now = func() time.Time {
		return time.Now().Add(time.Duration(clock.Load()))
	}
	ing := testenv.RestateEndpoint(t,
		runsignals.ObjectDefinition(&runsignals.Object{Approvals: approvals}),
		runsignals.GateDefinition(&runsignals.Gate{Callers: verifier}))
	tk := tenancy.KeyFor("iss-a", "tenant-1")
	objKey, err := runsignals.ObjectKey(tk, "run-1")
	if err != nil {
		t.Fatal(err)
	}
	approvalKey, err := approvalstate.Key(tk, "run-1", "aw_1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := approvals.Create(ctx, approvalKey, "run:run-1", "sha256:h"); err != nil {
		t.Fatalf("Create: %v", err)
	}
	return &callerWorld{ing: ing, approvals: approvals, objKey: objKey, approvalKey: approvalKey, clock: clock}
}

func (w *callerWorld) decideInput() runsignals.TransitionInput {
	return runsignals.TransitionInput{
		ApprovalKey: w.approvalKey,
		From:        approvalstate.StatePending,
		To:          approvalstate.StateDecided,
		Author:      "approve:jti-forged",
		Decision:    "approve",
		Approver:    "idn_1",
	}
}

// gateBody is the gate's input for in on this world's object.
func (w *callerWorld) gateBody(t *testing.T, in runsignals.TransitionInput) []byte {
	t.Helper()
	return mustJSON(t, runsignals.GateInput{ObjectKey: w.objKey, Transition: in})
}

// post sends body to the public RunSignalsGate/Transition with an optional
// caller header, returning the HTTP status.
func (w *callerWorld) post(ctx context.Context, t *testing.T, body []byte, token string) int {
	t.Helper()
	u := strings.TrimSuffix(w.ing.BaseURL, "/") + "/RunSignalsGate/Transition"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set(callerauth.Header, token)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer func() { _ = res.Body.Close() }()
	return res.StatusCode
}

func (w *callerWorld) assertPending(ctx context.Context, t *testing.T, what string) {
	t.Helper()
	rec, err := w.approvals.Get(ctx, w.approvalKey)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if rec.State != approvalstate.StatePending || rec.Version != 1 {
		t.Errorf("%s changed the approval: %+v", what, rec)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestUnsignedTransitionRefused (R3 Task 16b): an unsigned transition through
// the ingress (RunSignalsGate/Transition) is refused with the opaque error,
// and the record is unchanged.
func TestUnsignedTransitionRefused(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	w := newCallerWorld(t)
	unsigned := w.ing
	unsigned.Caller = nil
	var res runsignals.TransitionResult
	err := runsignals.CallTransition(ctx, &unsigned, w.objKey, w.decideInput(), &res)
	var httpErr *restatex.HTTPError
	if !errors.As(err, &httpErr) || httpErr.Status != http.StatusForbidden {
		t.Fatalf("unsigned Transition = %v, want 403", err)
	}
	if !strings.Contains(httpErr.Debug(), "caller refused") || strings.Contains(httpErr.Debug(), "aw_1") || strings.Contains(httpErr.Debug(), "run-1") {
		t.Errorf("refusal body is not the opaque one: %q", httpErr.Debug())
	}
	w.assertPending(ctx, t, "an unsigned Transition")
}

// TestSignedTransitionRefusals (R3 Task 16b): a token for another handler, from
// a caller not listed for the gate (bridge), over another body, naming
// another object key, expired, or with a future iat is refused, and the
// record is unchanged. Each refusal is the same 403.
func TestSignedTransitionRefusals(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	w := newCallerWorld(t)
	body := w.gateBody(t, w.decideInput())
	apigw := callerauthtest.Signer(callerauth.RoleAPIGW)
	bridge := callerauthtest.Signer(callerauth.RoleBridge)
	now := time.Now()
	sign := func(s *callerauth.Signer, at time.Time, aud string, b []byte) string {
		tok, err := s.SignAt(at, aud, w.objKey, b)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	otherObj, err := runsignals.ObjectKey(tenancy.KeyFor("iss-a", "tenant-1"), "run-2")
	if err != nil {
		t.Fatal(err)
	}
	forOtherKey, err := apigw.SignAt(now, callerauthtest.TransitionAudience, otherObj, body)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		token string
	}{
		{"wrong aud", sign(apigw, now, "RunSignals/Enqueue", body)},
		{"caller not listed (bridge)", sign(bridge, now, callerauthtest.TransitionAudience, body)},
		{"body hash mismatch", sign(apigw, now, callerauthtest.TransitionAudience, w.gateBody(t, runsignals.TransitionInput{ApprovalKey: w.approvalKey}))},
		{"another object key (I2)", forOtherKey},
		{"the old handler's aud", sign(apigw, now, "RunSignals/Transition", body)},
		{"expired", sign(apigw, now.Add(-2*time.Minute), callerauthtest.TransitionAudience, body)},
		{"future iat", sign(apigw, now.Add(3*time.Minute), callerauthtest.TransitionAudience, body)},
		{"not a token", "not-a-token"},
	}
	for _, tc := range cases {
		if got := w.post(ctx, t, body, tc.token); got != http.StatusForbidden {
			t.Errorf("%s: status %d, want 403", tc.name, got)
		}
		w.assertPending(ctx, t, tc.name)
	}
}

// TestReplayedCallerTokenRefused (R3 Task 16b): a jti accepted once is refused
// on a second invocation, even with the same body.
func TestReplayedCallerTokenRefused(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	w := newCallerWorld(t)
	// A transition that changes nothing (the record is not held) so the
	// first, accepted call leaves the record pending.
	in := runsignals.TransitionInput{ApprovalKey: w.approvalKey, From: approvalstate.StateHeld, To: approvalstate.StateExpired, Author: "sweeper:1"}
	body := w.gateBody(t, in)
	tok, err := callerauthtest.Signer(callerauth.RoleRuntimeInternal).Sign(callerauthtest.TransitionAudience, w.objKey, body)
	if err != nil {
		t.Fatal(err)
	}
	if got := w.post(ctx, t, body, tok); got != http.StatusOK {
		t.Fatalf("first use: status %d, want 200", got)
	}
	if got := w.post(ctx, t, body, tok); got != http.StatusForbidden {
		t.Errorf("replayed jti: status %d, want 403", got)
	}
}

// TestCallerVerificationJournaled (R3 Task 16b): a Restate retry of the same
// invocation passes, because the verification outcome is journaled. The first
// attempt fails after the check; before the retry the verifier's clock moves
// past the token's expiry, so a check that ran again would refuse it.
func TestCallerVerificationJournaled(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	w := newCallerWorld(t)
	var failed atomic.Bool
	restore := runsignals.SetAfterGateVerifyForTest(func() error {
		if failed.CompareAndSwap(false, true) {
			w.clock.Store(int64(10 * time.Minute))
			return errors.New("injected failure after the caller check")
		}
		return nil
	})
	t.Cleanup(restore)
	var res runsignals.TransitionResult
	if err := runsignals.CallTransition(ctx, &w.ing, w.objKey, w.decideInput(), &res); err != nil {
		t.Fatalf("Transition with a retry: %v", err)
	}
	if !failed.Load() {
		t.Fatal("the injected failure never ran")
	}
	if !res.Won || res.Current.State != approvalstate.StateDecided {
		t.Errorf("result = %+v, want the decision won", res)
	}
}

// TestPublicTransitionRefusesBinding (Kin's interim rule, kept): a signed
// caller cannot supply a Binding on a non-creation transition.
func TestPublicTransitionRefusesBinding(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	w := newCallerWorld(t)
	in := w.decideInput()
	in.Binding = &runsignals.Binding{Iss: "https://evil.example", Thread: "t", AT: "at"}
	var res runsignals.TransitionResult
	err := runsignals.CallTransition(ctx, &w.ing, w.objKey, in, &res)
	var httpErr *restatex.HTTPError
	if !errors.As(err, &httpErr) || httpErr.Status < 400 || httpErr.Status >= 500 {
		t.Fatalf("Transition with a binding = %v, want a 4xx refusal", err)
	}
	w.assertPending(ctx, t, "a Transition with a binding")
}

// TestTransitionInternalAndRearmPrivate: the object's handlers are
// ingress-private (and it has no public Transition any more), so the ingress
// refuses them whatever the caller.
func TestTransitionInternalAndRearmPrivate(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	w := newCallerWorld(t)
	var res runsignals.TransitionResult
	err := w.ing.Call(ctx, "RunSignals", w.objKey, "TransitionInternal", w.decideInput(), &res)
	var httpErr *restatex.HTTPError
	if !errors.As(err, &httpErr) || httpErr.Status < 400 || httpErr.Status >= 500 {
		t.Fatalf("TransitionInternal through the ingress = %v, want a 4xx", err)
	}
	err = w.ing.Call(ctx, "RunSignals", w.objKey, "Transition", w.decideInput(), &res)
	if !errors.As(err, &httpErr) || httpErr.Status < 400 || httpErr.Status >= 500 {
		t.Fatalf("RunSignals/Transition through the ingress = %v, want a 4xx (removed)", err)
	}
	var rec approvalstate.Record
	err = w.ing.Call(ctx, "RunSignals", w.objKey, "Rearm", runsignals.RearmInput{ApprovalKey: w.approvalKey, Awakeable: "aw_forged"}, &rec)
	if !errors.As(err, &httpErr) || httpErr.Status < 400 || httpErr.Status >= 500 {
		t.Fatalf("Rearm through the ingress = %v, want a 4xx", err)
	}
	w.assertPending(ctx, t, "the private handlers")
	got, _ := w.approvals.Get(ctx, w.approvalKey)
	if got.Awakeable != "" {
		t.Errorf("a forged Rearm registered awakeable %q", got.Awakeable)
	}
}

// TestGateVerifiesAtAdmission (R3 Task 16b, I3): the caller is verified when
// the gate admits the call, not when the RunSignals object's lock is free. A
// second transition queues behind a first that holds the object; while it
// waits, the verifier's clock moves past its token's expiry. It still
// applies, because its token was checked on admission.
func TestGateVerifiesAtAdmission(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	w := newCallerWorld(t)
	tk := tenancy.KeyFor("iss-a", "tenant-1")
	secondKey, err := approvalstate.Key(tk, "run-1", "aw_2")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.approvals.Create(ctx, secondKey, "run:run-1", "sha256:h"); err != nil {
		t.Fatalf("Create: %v", err)
	}
	release := make(chan struct{})
	var blocked atomic.Bool
	restoreKV := runsignals.SetAfterTransitionKVWriteForTest(func(key string, _ bool) error {
		if key == w.approvalKey && blocked.CompareAndSwap(false, true) {
			<-release
		}
		return nil
	})
	t.Cleanup(restoreKV)
	verified := make(chan struct{}, 4)
	restoreGate := runsignals.SetAfterGateVerifyForTest(func() error {
		verified <- struct{}{}
		return nil
	})
	t.Cleanup(restoreGate)

	first := make(chan error, 1)
	go func() {
		var res runsignals.TransitionResult
		first <- runsignals.CallTransition(ctx, &w.ing, w.objKey, w.decideInput(), &res)
	}()
	select {
	case <-verified:
	case <-time.After(30 * time.Second):
		t.Fatal("the first call was not admitted")
	}
	for deadline := time.Now().Add(30 * time.Second); !blocked.Load(); {
		if time.Now().After(deadline) {
			t.Fatal("the first transition never reached the object")
		}
		time.Sleep(20 * time.Millisecond)
	}
	second := make(chan error, 1)
	var secondRes runsignals.TransitionResult
	go func() {
		second <- runsignals.CallTransition(ctx, &w.ing, w.objKey, runsignals.TransitionInput{
			ApprovalKey: secondKey, From: approvalstate.StatePending, To: approvalstate.StateCancelled, Author: "appstop:x",
		}, &secondRes)
	}()
	select {
	case <-verified:
	case <-time.After(30 * time.Second):
		t.Fatal("the second call was not admitted while the object was busy")
	}
	// The second call now waits on the object's lock; its token "expires".
	w.clock.Store(int64(10 * time.Minute))
	close(release)
	if err := <-first; err != nil {
		t.Fatalf("first transition: %v", err)
	}
	if err := <-second; err != nil {
		t.Fatalf("second transition, verified at admission: %v", err)
	}
	if !secondRes.Won || secondRes.Current.State != approvalstate.StateCancelled {
		t.Errorf("second result = %+v, want it won", secondRes)
	}
}
