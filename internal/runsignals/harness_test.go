package runsignals_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	agentsv1 "github.com/laenenai/agent-runtime/gen/go/app/agents/v1"
	"github.com/laenenai/agent-runtime/gen/go/app/agents/v1/v1connect"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/approvalstate"
	"github.com/laenenai/agent-runtime/internal/audit"
	"github.com/laenenai/agent-runtime/internal/callerauth"
	"github.com/laenenai/agent-runtime/internal/callerauth/callerauthtest"
	"github.com/laenenai/agent-runtime/internal/keyring"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/runsignals"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
	"github.com/laenenai/agent-runtime/internal/toolauth"

	"github.com/nats-io/nats.go/jetstream"
)

const (
	testIss        = "https://app.example"
	testAppName    = "app-example"
	testTenant     = "org_1"
	testDeployment = "agent-runtime:test"
	testAudience   = "app-agents"
	actionHashZero = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

// received is one ReportRunSignal request the fake app saw, with its token's
// claims.
type received struct {
	Req    *agentsv1.ReportRunSignalRequest
	Claims map[string]any
	At     time.Time
}

// answerFunc decides the fake app's answer to the n-th request (1-based) of
// one run. hang blocks until the request's context ends.
type answerFunc func(n int, req *agentsv1.ReportRunSignalRequest) (result agentsv1.ReportRunSignalResponse_Result, fail bool, hang bool)

// fakeApp is the app side of app.agents.v1.RunSignals.
type fakeApp struct {
	mu       sync.Mutex
	byRun    map[string][]received
	answers  map[string]answerFunc
	notify   chan struct{}
	inFlight map[string]int
	maxConc  map[string]int
}

func newFakeApp() *fakeApp {
	return &fakeApp{
		byRun:    map[string][]received{},
		answers:  map[string]answerFunc{},
		notify:   make(chan struct{}, 1024),
		inFlight: map[string]int{},
		maxConc:  map[string]int{},
	}
}

func (f *fakeApp) setAnswer(run string, a answerFunc) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.answers[run] = a
}

func (f *fakeApp) ReportRunSignal(ctx context.Context, req *connect.Request[agentsv1.ReportRunSignalRequest]) (*connect.Response[agentsv1.ReportRunSignalResponse], error) {
	claims := tokenClaims(req.Header().Get("Authorization"))
	run := req.Msg.GetRunId()
	f.mu.Lock()
	f.byRun[run] = append(f.byRun[run], received{Req: req.Msg, Claims: claims, At: time.Now()})
	n := len(f.byRun[run])
	answer := f.answers[run]
	f.inFlight[run]++
	if f.inFlight[run] > f.maxConc[run] {
		f.maxConc[run] = f.inFlight[run]
	}
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		f.inFlight[run]--
		f.mu.Unlock()
		select {
		case f.notify <- struct{}{}:
		default:
		}
	}()
	result := agentsv1.ReportRunSignalResponse_RESULT_ACCEPTED
	if answer != nil {
		r, fail, hang := answer(n, req.Msg)
		if hang {
			<-ctx.Done()
			return nil, connect.NewError(connect.CodeUnavailable, errors.New("hung"))
		}
		if fail {
			return nil, connect.NewError(connect.CodeUnavailable, errors.New("down"))
		}
		result = r
	}
	return connect.NewResponse(&agentsv1.ReportRunSignalResponse{Result: result}), nil
}

func (f *fakeApp) requests(run string) []received {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]received(nil), f.byRun[run]...)
}

func (f *fakeApp) maxConcurrent(run string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.maxConc[run]
}

// tokenClaims decodes a bearer JWT's payload without verifying it: the test
// reads what the runtime minted.
func tokenClaims(header string) map[string]any {
	token := strings.TrimPrefix(header, "Bearer ")
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil
	}
	var out map[string]any
	if json.Unmarshal(raw, &out) != nil {
		return nil
	}
	return out
}

// fakeIssuers is a mutable Registry.Current.
type fakeIssuers struct {
	mu     sync.Mutex
	issuer appauth.Issuer
	err    error
}

func (f *fakeIssuers) Current(_ context.Context, iss string) (appauth.Issuer, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return appauth.Issuer{}, f.err
	}
	if iss != f.issuer.Iss {
		return appauth.Issuer{}, appauth.ErrRemoved
	}
	return f.issuer, nil
}

func (f *fakeIssuers) set(iss appauth.Issuer, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.issuer, f.err = iss, err
}

// fakeClock is the delivery's clock.
type fakeClock struct {
	mu     sync.Mutex
	offset time.Duration
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return time.Now().Add(c.offset)
}

func (c *fakeClock) set(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.offset = d
}

// harness is one Restate endpoint with the RunSignals object and the delivery
// service, a fake app, NATS stores and a key manager.
type harness struct {
	ing       restatex.Ingress
	js        jetstream.JetStream
	approvals *approvalstate.Store
	records   *runrecord.Store
	backlog   *runsignals.BacklogStore
	app       *fakeApp
	appURL    string
	issuers   *fakeIssuers
	clock     *fakeClock
	tk        tenancy.Key
	object    *runsignals.Object
	sealer    *runsignals.Sealer
	keys      *toggleKeys
	audit     *toggleAudit
}

// toggleKeys is the key manager with a switch that makes every key operation
// fail, as an unreachable keyring would.
type toggleKeys struct {
	keyring.KeyManager
	fail atomic.Bool
}

func (k *toggleKeys) GenerateDEK(ctx context.Context, kek keyring.KEKID, id keyring.KeyID) (keyring.DEK, keyring.WrappedDEK, error) {
	if k.fail.Load() {
		return keyring.DEK{}, keyring.WrappedDEK{}, errors.New("keyring unavailable")
	}
	return k.KeyManager.GenerateDEK(ctx, kek, id)
}

func (k *toggleKeys) UnwrapDEK(ctx context.Context, w keyring.WrappedDEK) (keyring.DEK, error) {
	if k.fail.Load() {
		return keyring.DEK{}, errors.New("keyring unavailable")
	}
	return k.KeyManager.UnwrapDEK(ctx, w)
}

// toggleAudit is the RunSignalAudit service with a switch that makes the
// audit stream refuse every publish.
type toggleAudit struct {
	svc      *runsignals.AuditService
	js       jetstream.JetStream
	down     atomic.Bool
	attempts atomic.Int32
}

func (a *toggleAudit) publish(ctx context.Context, rec audit.SignalRecord) error {
	a.attempts.Add(1)
	if a.down.Load() {
		return errors.New("audit stream down")
	}
	return audit.PublishSignal(ctx, a.js, rec)
}

func newHarness(t *testing.T) *harness {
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
	records, err := runrecord.Open(ctx, js)
	if err != nil {
		t.Fatalf("runrecord.Open: %v", err)
	}
	backlog, err := runsignals.OpenBacklog(ctx, js)
	if err != nil {
		t.Fatalf("runsignals.OpenBacklog: %v", err)
	}
	keys := &toggleKeys{KeyManager: testenv.Keys(t)}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	app := newFakeApp()
	mux := http.NewServeMux()
	path, handler := v1connect.NewRunSignalsHandler(app)
	mux.Handle(path, handler)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	appURL := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)

	issuers := &fakeIssuers{}
	issuers.set(testIssuer(appURL), nil)
	clock := &fakeClock{}
	sealer := &runsignals.Sealer{JS: js, Keys: keys}
	auditSvc := &toggleAudit{}
	auditSvc.svc = &runsignals.AuditService{JS: js, Publisher: auditSvc.publish}
	object := &runsignals.Object{
		Approvals:      approvals,
		Sealer:         sealer,
		Audit:          true,
		Backlog:        backlog,
		InitialBackoff: 100 * time.Millisecond,
		MaxBackoff:     400 * time.Millisecond,
	}
	delivery := &runsignals.Delivery{
		Records:      records,
		Issuers:      issuers,
		Signer:       toolauth.NewSigner(priv, "test-kid"),
		DeploymentID: testDeployment,
		Sealer:       sealer,
		Now:          clock.now,
	}
	auditSvc.js = js
	// Bound as the runtime registers them (ingress-private delivery handlers);
	// the tests reach those handlers through the endpoint's relay.
	ing := testenv.RestateEndpoint(t,
		runsignals.ObjectDefinition(object),
		runsignals.GateDefinition(&runsignals.Gate{Callers: callerauthtest.Verifier()}),
		runsignals.DeliveryDefinition(delivery),
		runsignals.AuditDefinition(auditSvc.svc),
	)
	return &harness{
		ing: ing, js: js, approvals: approvals, records: records, backlog: backlog,
		app: app, appURL: appURL, issuers: issuers, clock: clock,
		tk: tenancy.KeyFor(testIss, testTenant), object: object,
		sealer: sealer, keys: keys, audit: auditSvc,
	}
}

func testIssuer(url string) appauth.Issuer {
	return appauth.Issuer{
		Iss:          testIss,
		Name:         testAppName,
		DeploymentID: testDeployment,
		Capabilities: map[appauth.Capability]appauth.Endpoint{
			appauth.CapSignals: {URL: url, Audience: testAudience},
			appauth.CapLanding: {URL: url, Audience: testAudience},
		},
	}
}

// binding is the run's binding with the signals capability snapshot.
func (h *harness) binding(run string) *runsignals.Binding {
	return &runsignals.Binding{
		Iss:     testIss,
		AppName: testAppName,
		Sub:     "idn_1",
		Tenant:  testTenant,
		Thread:  "thr_1",
		MJTI:    "mjti-" + run,
		AT:      "at_" + run,
		Signals: appauth.Endpoint{URL: h.appURL, Audience: testAudience},
		MaxEnd:  time.Now().Add(time.Hour).Unix(),
	}
}

// putRun writes the run's record, running, with a maximum end in an hour.
func (h *harness) putRun(t *testing.T, run string) {
	t.Helper()
	if err := h.records.Put(context.Background(), run, runrecord.Record{
		TenantKey: h.tk,
		IssuerKey: tenancy.IssuerKeyFor(testIss),
		AT:        "at_" + run,
		MJTI:      "mjti-" + run,
		State:     runrecord.StateRunning,
		MaxEnd:    time.Now().Add(time.Hour).Unix(),
	}); err != nil {
		t.Fatalf("put run record: %v", err)
	}
}

func (h *harness) objKey(t *testing.T, run string) string {
	t.Helper()
	k, err := runsignals.ObjectKey(h.tk, run)
	if err != nil {
		t.Fatalf("ObjectKey: %v", err)
	}
	return k
}

func (h *harness) approvalKey(t *testing.T, run, approval string) string {
	t.Helper()
	k, err := approvalstate.Key(h.tk, run, approval)
	if err != nil {
		t.Fatalf("approvalstate.Key: %v", err)
	}
	return k
}

// transition calls RunSignals/Transition through the ingress.
func (h *harness) transition(t *testing.T, run string, in runsignals.TransitionInput) runsignals.TransitionResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var out runsignals.TransitionResult
	if err := runsignals.CallTransition(ctx, &h.ing, h.objKey(t, run), in, &out); err != nil {
		t.Fatalf("Transition %s->%s: %v", in.From, in.To, err)
	}
	return out
}

// enqueue calls RunSignals/Enqueue through the ingress.
func (h *harness) enqueue(t *testing.T, run string, sigs ...runsignals.Signal) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := testenv.RelayCall(ctx, &h.ing, testenv.RelayObject, "RunSignals", h.objKey(t, run), "Enqueue",
		runsignals.EnqueueInput{Binding: h.binding(run), Signals: sigs}, nil); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
}

// request creates the approval pending with its approval_requested signal.
func (h *harness) request(t *testing.T, run, approval, tool, args string) runsignals.Signal {
	t.Helper()
	sig, err := runsignals.ApprovalRequested(run, runsignals.ApprovalRequestedInput{
		ApprovalID:    approval,
		Tool:          tool,
		ArgumentsJSON: args,
		ActionHash:    mustActionHash(t, tool, args),
		ExpiresAt:     time.Now().Add(10 * time.Minute),
	})
	if err != nil {
		t.Fatalf("ApprovalRequested: %v", err)
	}
	// The run seals approval_requested itself before it calls Transition.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sealed, err := h.sealer.SealSignal(ctx, h.tk, "at_"+run, run, sig)
	if err != nil {
		t.Fatalf("SealSignal: %v", err)
	}
	h.transition(t, run, runsignals.TransitionInput{
		ApprovalKey: h.approvalKey(t, run, approval),
		From:        runsignals.StateNone,
		To:          approvalstate.StatePending,
		Author:      "run:" + run,
		ActionHash:  mustActionHash(t, tool, args),
		Binding:     h.binding(run),
		Signals:     []runsignals.Signal{sealed},
	})
	return sig
}

// resolve moves the approval from one state to another with its
// approval_resolved signal (plus any extra signals).
func (h *harness) resolve(t *testing.T, run, approval, from, to, author string, extra ...runsignals.Signal) runsignals.TransitionResult {
	t.Helper()
	sig, err := runsignals.ApprovalResolved(run, approval, to)
	if err != nil {
		t.Fatalf("ApprovalResolved: %v", err)
	}
	in := runsignals.TransitionInput{
		ApprovalKey: h.approvalKey(t, run, approval),
		From:        from,
		To:          to,
		Author:      author,
		Signals:     append([]runsignals.Signal{sig}, extra...),
	}
	if to == approvalstate.StateDecided {
		in.Decision = "approve"
		in.Approver = "idn_approver"
	}
	// A move to cancelled that sends run_stopped stores its reason, as every
	// caller does (RunSignals refuses it otherwise).
	for _, x := range extra {
		stop, ok := x.Payload.(*agentsv1.RunStoppedSignal)
		if x.Kind != runsignals.KindRunStopped || !ok {
			continue
		}
		for _, reason := range runsignals.StopReasons() {
			if want, _ := runsignals.RunStopped(run, reason); want.Payload.(*agentsv1.RunStoppedSignal).GetReason() == stop.GetReason() {
				in.StopReason = reason
			}
		}
	}
	return h.transition(t, run, in)
}

func mustActionHash(t *testing.T, tool, args string) string {
	t.Helper()
	h, err := appauth.ActionHash(tool, json.RawMessage(args))
	if err != nil {
		t.Fatalf("ActionHash: %v", err)
	}
	return h
}

// waitFor polls cond until it holds or the timeout passes.
func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// waitRequests waits until the fake app saw at least n requests for run.
func (h *harness) waitRequests(t *testing.T, run string, n int) []received {
	t.Helper()
	waitFor(t, 30*time.Second, "signal requests", func() bool { return len(h.app.requests(run)) >= n })
	return h.app.requests(run)
}

// head reads the object's shared Head handler. Head is ingress-private, so
// the read goes through the relay, from a Restate context.
func (h *harness) head(t *testing.T, run string) runsignals.Head {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var out runsignals.Head
	if err := testenv.RelayCall(ctx, &h.ing, testenv.RelayObject, "RunSignals", h.objKey(t, run), "Head", nil, &out); err != nil {
		t.Fatalf("Head: %v", err)
	}
	return out
}

// waitDrained waits until the run's queue is empty.
func (h *harness) waitDrained(t *testing.T, run string) {
	t.Helper()
	waitFor(t, 30*time.Second, "an empty outbox", func() bool { return !h.head(t, run).Present })
}

// kinds lists the kinds of the requests the app accepted, in arrival order.
func kindsOf(reqs []received) []string {
	out := make([]string, 0, len(reqs))
	for _, r := range reqs {
		switch r.Req.GetBody().(type) {
		case *agentsv1.ReportRunSignalRequest_ApprovalRequested:
			out = append(out, runsignals.KindApprovalRequested)
		case *agentsv1.ReportRunSignalRequest_ApprovalResolved:
			out = append(out, runsignals.KindApprovalResolved+"/"+r.Req.GetApprovalResolved().GetOutcome().String())
		case *agentsv1.ReportRunSignalRequest_RunStopped:
			out = append(out, runsignals.KindRunStopped)
		}
	}
	return out
}

// distinct drops repeated signal ids, keeping the first arrival.
func distinct(reqs []received) []received {
	seen := map[string]bool{}
	var out []received
	for _, r := range reqs {
		if seen[r.Req.GetSignalId()] {
			continue
		}
		seen[r.Req.GetSignalId()] = true
		out = append(out, r)
	}
	return out
}

// runtimeIngress is the harness ingress signed as runtime-internal, as the
// runtime's ops scanner reads RunSignalsGate/QueueState (R3 Task 16g).
func (h *harness) runtimeIngress() *restatex.Ingress {
	c := h.ing
	c.Caller = callerauthtest.Signer(callerauth.RoleRuntimeInternal)
	return &c
}
