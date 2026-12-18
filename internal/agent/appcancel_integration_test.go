package agent_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/nats-io/nats.go/jetstream"
	restate "github.com/restatedev/sdk-go"

	threadsv1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/threads/v1"
	threadsv1connect "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/threads/v1/v1connect"
	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	v1connect "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1/agentruntimev1connect"
	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/apigw"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/appcontrols"
	"github.com/laenenai/agent-runtime/internal/appfake"
	"github.com/laenenai/agent-runtime/internal/approvalstate"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/heldstate"
	"github.com/laenenai/agent-runtime/internal/keyring"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/runkeys"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/runsignals"
	"github.com/laenenai/agent-runtime/internal/sandbox/session"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// flakyRunSignals is the RunSignals object with one test switch: it can make
// every pending -> cancelled transition fail as if the approval store were
// down, while all other transitions pass through to the real store.
type flakyRunSignals struct {
	real        *runsignals.Object
	failCancel  atomic.Bool
	cancelCalls atomic.Int32
}

func (*flakyRunSignals) ServiceName() string { return "RunSignals" }

func (f *flakyRunSignals) Transition(ctx restate.ObjectContext, in runsignals.TransitionInput) (runsignals.TransitionResult, error) {
	if in.From == approvalstate.StatePending && in.To == approvalstate.StateCancelled && f.failCancel.Load() {
		f.cancelCalls.Add(1)
		return runsignals.TransitionResult{}, restate.TerminalErrorf("approval store is unavailable")
	}
	return f.real.Transition(ctx, in)
}

// toggleCancelStore is the run's view of the app-control store. Its Cancelled
// read can fail on demand so a test can prove a KV error never becomes a
// cancel outcome.
type toggleCancelStore struct {
	*appcontrols.Store
	fail  atomic.Bool
	fails atomic.Int32
}

func (s *toggleCancelStore) Cancelled(ctx context.Context, tk tenancy.Key, at, mjti string, now time.Time) (bool, error) {
	if s.fail.Load() {
		s.fails.Add(1)
		return false, errors.New("controls store unavailable")
	}
	return s.Store.Cancelled(ctx, tk, at, mjti, now)
}

// cancelWorldSender forwards the gateway's calls to Restate. It can drop the
// one-way ApprovalDelivery call and can apply a cancel immediately before the
// Thread/Send that starts a run, to exercise the check-to-start window.
type cancelWorldSender struct {
	ing          *restatex.Ingress
	dropDelivery atomic.Bool
	beforeSend   func(ctx context.Context) error
	deliveries   atomic.Int32
}

func (s *cancelWorldSender) Call(ctx context.Context, service, key, handler string, in, out any) error {
	if service == "Thread" && handler == "Send" && s.beforeSend != nil {
		if err := s.beforeSend(ctx); err != nil {
			return err
		}
	}
	return s.ing.Call(ctx, service, key, handler, in, out)
}

func (s *cancelWorldSender) SendIdempotent(ctx context.Context, service, key, handler, idempotencyKey string, in any) error {
	s.deliveries.Add(1)
	if s.dropDelivery.Load() {
		return nil
	}
	return s.ing.SendIdempotent(ctx, service, key, handler, idempotencyKey, in)
}

func (s *cancelWorldSender) ResolveAwakeable(ctx context.Context, id string, payload any) error {
	return s.ing.ResolveAwakeable(ctx, id, payload)
}

type cancelWorldOpts struct {
	script            func(n int32) []string
	regTools          []tools.Tool
	waitSecs          uint32
	holdSecs          uint32
	configureSettings func(*appauth.Settings)
}

type cancelWorld struct {
	t         *testing.T
	ctx       context.Context
	cancel    context.CancelFunc
	js        jetstream.JetStream
	ing       *restatex.Ingress
	app       *appfake.App
	reg       *appauth.Registry
	replay    authn.ReplayCache
	store     *appcontrols.Store
	runStore  *toggleCancelStore
	records   *runrecord.Store
	approvals *approvalstate.Store
	reader    *toggleApprovalStore
	signals   *flakyRunSignals
	resolver  *lateResolver
	sender    *cancelWorldSender
	keys      keyring.KeyManager
	tk        tenancy.Key
	at        string
	threadKey string
	settings  appauth.Settings
	caps      map[appauth.Capability]appauth.Endpoint
	gwA       threadsv1connect.ThreadServiceClient
	gwB       threadsv1connect.ThreadServiceClient
	controlA  v1connect.ControlServiceClient
	controlB  v1connect.ControlServiceClient
	runs      v1connect.RunServiceClient
	mjtiSeq   int
	ctlSeq    int
}

func newCancelWorld(t *testing.T, opts cancelWorldOpts) *cancelWorld {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)

	nc, js := testenv.NATS(t)
	records, err := runrecord.Open(ctx, js)
	if err != nil {
		t.Fatalf("runrecord.Open: %v", err)
	}
	approvals, err := approvalstate.Open(ctx, js)
	if err != nil {
		t.Fatalf("approvalstate.Open: %v", err)
	}
	store, err := appcontrols.Open(ctx, js)
	if err != nil {
		t.Fatalf("appcontrols.Open: %v", err)
	}
	app := appfake.Start(t, appfake.Options{Iss: appTestIssuer, DeploymentID: appTestDeploymentID})

	caps := map[appauth.Capability]appauth.Endpoint{
		appauth.CapSignals: {URL: app.Endpoint(), Audience: "signals-aud"},
		appauth.CapLanding: {URL: app.Endpoint(), Audience: "landing-aud"},
	}
	doc := fmt.Sprintf("deployment_id: %q\nissuers:\n  - iss: %q\n    name: app\n    jwks_url: %q\n    dev: true\n    capabilities:\n      signals:\n        endpoint: %q\n        audience: signals-aud\n      landing:\n        endpoint: %q\n        audience: landing-aud\n",
		appTestDeploymentID, appTestIssuer, app.JWKSURL(), app.Endpoint(), app.Endpoint())
	issuersPath := filepath.Join(t.TempDir(), "issuers.yaml")
	if err := os.WriteFile(issuersPath, []byte(doc), 0o600); err != nil {
		t.Fatalf("write issuers: %v", err)
	}
	reg, err := appauth.LoadIssuers(issuersPath, false)
	if err != nil {
		t.Fatalf("LoadIssuers: %v", err)
	}

	reader := &toggleApprovalStore{Store: approvals}
	runControls := &toggleCancelStore{Store: store}
	signals := &flakyRunSignals{real: &runsignals.Object{Approvals: approvals}}
	resolver := &lateResolver{}
	keys := testenv.Keys(t)

	script := opts.script
	if script == nil {
		script = func(int32) []string { return text("done") }
	}
	llmSrv := scriptedLiteLLM(t, script)
	w := &agent.RunWorkflow{
		LLM:          llm.NewOpenAICompatible(llmSrv.URL, "test-key", nil),
		Model:        "test-model",
		Models:       []string{"test-model"},
		ModelClasses: map[string]string{"test-model": agent.ModelClassLocal},
		MaxSteps:     5,
		Registry:     tools.NewRegistry(opts.regTools...),
		Pub:          events.NewPublisher(js),
		Audit:        js,
		Records:      records,
		Approvals:    reader,
		AppControls:  runControls,
		Keys:         keys,
		Issuers: &scriptedIssuerSource{issuer: appauth.Issuer{
			Iss:          appTestIssuer,
			DeploymentID: appTestDeploymentID,
			Capabilities: caps,
		}},
	}
	ing := testenv.RestateEndpoint(t,
		restate.Reflect(w),
		restate.Reflect(&agent.ThreadObject{}),
		restate.Reflect(signals),
		restate.Reflect(&agent.AppControl{Controls: store, Records: records, JS: js, Keys: keys}),
		restate.Reflect(&agent.ApprovalDelivery{Approvals: approvals, Resolver: resolver}),
		restate.Reflect(&session.Object{NC: nc, JS: js, Keys: keys}),
	)
	resolver.ing.Store(&ing)

	settings := appLimitSettings("t1", "s1")
	settings.Aud = appTestDeploymentID
	settings.Limits.ModelCalls = 5
	settings.Limits.Seconds = 60
	settings.Limits.MaxRunSeconds = 600
	settings.ApprovalWaitSeconds = opts.waitSecs
	settings.ApprovalHoldSeconds = opts.holdSecs
	if opts.configureSettings != nil {
		opts.configureSettings(&settings)
	}
	tk := tenancy.KeyFor(appTestIssuer, "t1")
	at := appauth.InternalThreadID(appTestIssuer, "s1")
	threadKey := agent.ThreadKey(tk, at)
	var put agent.PutResult
	if err := ing.Call(ctx, "Thread", threadKey, "CreateThread", agent.CreateThreadInput{
		Settings:     settings,
		Capabilities: caps,
	}, &put); err != nil {
		t.Fatalf("CreateThread: %v", err)
	}

	replay := authn.NewMemoryReplayCache()
	sender := &cancelWorldSender{ing: &ing}
	cfg := apigw.Config{
		DevAuth:      true,
		App:          reg,
		DeploymentID: appTestDeploymentID,
		Replay:       replay,
		Keys:         keys,
	}
	srvA := httptest.NewServer(apigw.New(cfg, js, sender))
	t.Cleanup(srvA.Close)
	srvB := httptest.NewServer(apigw.New(cfg, js, sender))
	t.Cleanup(srvB.Close)
	hcA := srvA.Client()
	hcB := srvB.Client()

	return &cancelWorld{
		t:         t,
		ctx:       ctx,
		cancel:    cancel,
		js:        js,
		ing:       &ing,
		app:       app,
		reg:       reg,
		replay:    replay,
		store:     store,
		runStore:  runControls,
		records:   records,
		approvals: approvals,
		reader:    reader,
		signals:   signals,
		resolver:  resolver,
		sender:    sender,
		keys:      keys,
		tk:        tk,
		at:        at,
		threadKey: threadKey,
		settings:  settings,
		caps:      caps,
		gwA:       threadsv1connect.NewThreadServiceClient(hcA, srvA.URL),
		gwB:       threadsv1connect.NewThreadServiceClient(hcB, srvB.URL),
		controlA:  v1connect.NewControlServiceClient(hcA, srvA.URL),
		controlB:  v1connect.NewControlServiceClient(hcB, srvB.URL),
		runs:      v1connect.NewRunServiceClient(hcA, srvA.URL),
	}
}

func (w *cancelWorld) newMJTI() string {
	w.mjtiSeq++
	return fmt.Sprintf("mjti_%d", w.mjtiSeq)
}

func (w *cancelWorld) messageToken(mjti, content string) string {
	w.t.Helper()
	digest, err := appauth.MessagesDigest([]appauth.DigestMessage{{
		ID: "m1", Role: "user", Content: content,
	}})
	if err != nil {
		w.t.Fatalf("MessagesDigest: %v", err)
	}
	now := time.Now()
	return w.app.SignMessage(appauth.MessageToken{
		Iss:             appTestIssuer,
		Sub:             "u1",
		Tenant:          "t1",
		Thread:          "s1",
		SettingsVersion: 1,
		Messages:        digest,
		JTI:             mjti,
		IAT:             now.Unix(),
		EXP:             now.Unix() + 900,
	})
}

func (w *cancelWorld) sendMessage(gw threadsv1connect.ThreadServiceClient, token string) (string, error) {
	req := connect.NewRequest(&threadsv1.SendMessageRequest{
		ThreadId: "s1",
		Messages: []*v1.Message{{Id: "m1", Role: "user", Content: "hi"}},
	})
	req.Header().Set("Authorization", "Bearer "+token)
	res, err := gw.SendMessage(w.ctx, req)
	if err != nil {
		return "", err
	}
	return res.Msg.GetRunId(), nil
}

func (w *cancelWorld) start(mjti string) string {
	w.t.Helper()
	runID, err := w.sendMessage(w.gwA, w.messageToken(mjti, "hi"))
	if err != nil {
		w.t.Fatalf("SendMessage: %v", err)
	}
	return runID
}

func (w *cancelWorld) cancelCommand(mjti string, seq uint64) string {
	w.t.Helper()
	w.ctlSeq++
	now := time.Now()
	return w.app.SignControl(map[string]any{
		"tenant":           "t1",
		"action":           "cancel_run",
		"reason":           "",
		"seq":              seq,
		"decided":          now.Unix(),
		"duration_seconds": 0,
		"jti":              fmt.Sprintf("ctl_%d_%d", now.UnixNano(), w.ctlSeq),
		"iat":              now.Unix(),
		"exp":              now.Unix() + 300,
		"target":           map[string]any{"kind": "thread", "id": "s1", "mjti": mjti},
	})
}

func (w *cancelWorld) applyCancel(ctx context.Context, c v1connect.ControlServiceClient, mjti string, seq uint64) (*v1.ApplyAppControlResponse, error) {
	res, err := c.ApplyAppControl(ctx, connect.NewRequest(&v1.ApplyAppControlRequest{
		Command: w.cancelCommand(mjti, seq),
	}))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

func (w *cancelWorld) cancelInput(mjti string, seq uint64) agent.CancelInput {
	now := time.Now()
	return agent.CancelInput{
		TK:   w.tk,
		AT:   w.at,
		MJTI: mjti,
		Command: appauth.ControlCommand{
			Iss:     appTestIssuer,
			Tenant:  "t1",
			Action:  "cancel_run",
			JTI:     fmt.Sprintf("direct_%d", now.UnixNano()),
			Target:  appauth.ControlTarget{Kind: "thread", ID: "s1", MJTI: mjti},
			Seq:     seq,
			Decided: now.Unix(),
			IAT:     now.Unix(),
			EXP:     now.Unix() + 300,
		},
	}
}

func (w *cancelWorld) cancelStoreCommand(mjti string, seq uint64) appauth.ControlCommand {
	now := time.Now()
	return appauth.ControlCommand{
		Iss:     appTestIssuer,
		Tenant:  "t1",
		Action:  "cancel_run",
		JTI:     fmt.Sprintf("store_%d", now.UnixNano()),
		Target:  appauth.ControlTarget{Kind: "thread", ID: "s1", MJTI: mjti},
		Seq:     seq,
		Decided: now.Unix(),
		IAT:     now.Unix(),
		EXP:     now.Unix() + 300,
	}
}

func (w *cancelWorld) seedRun(t *testing.T, runID, mjti, state, pending string) {
	t.Helper()
	if err := w.records.PutMJTIIndex(w.ctx, w.tk, w.at, mjti, runID); err != nil {
		t.Fatalf("PutMJTIIndex: %v", err)
	}
	if err := w.records.Put(w.ctx, runID, runrecord.Record{
		TenantKey:       w.tk,
		IssuerKey:       tenancy.IssuerKeyFor(appTestIssuer),
		AT:              w.at,
		MJTI:            mjti,
		Space:           w.settings.Space,
		State:           state,
		PendingApproval: pending,
	}); err != nil {
		t.Fatalf("records.Put: %v", err)
	}
}

func (w *cancelWorld) heldStore(t *testing.T) *heldstate.Store {
	t.Helper()
	rk, err := runkeys.Open(w.ctx, w.js, w.keys, w.tk)
	if err != nil {
		t.Fatalf("runkeys.Open: %v", err)
	}
	hs, err := heldstate.Open(w.ctx, w.js, rk, w.tk)
	if err != nil {
		t.Fatalf("heldstate.Open: %v", err)
	}
	return hs
}

func (w *cancelWorld) seedHeldRun(t *testing.T, runID, mjti, approvalID string) (string, *heldstate.Store) {
	t.Helper()
	w.seedRun(t, runID, mjti, runrecord.StateHeld, approvalID)
	approvalKey, err := approvalstate.Key(w.tk, runID, approvalID)
	if err != nil {
		t.Fatalf("approvalstate.Key: %v", err)
	}
	actionHash, err := appauth.ActionHash("write_note", json.RawMessage(`{"title":"test"}`))
	if err != nil {
		t.Fatalf("ActionHash: %v", err)
	}
	if _, err := w.approvals.Create(w.ctx, approvalKey, "run:"+runID, actionHash); err != nil {
		t.Fatalf("approval Create: %v", err)
	}
	won, cur, err := w.approvals.Transition(w.ctx, approvalKey,
		approvalstate.Record{State: approvalstate.StatePending},
		approvalstate.Record{State: approvalstate.StateHeld, Author: "run:" + runID})
	if err != nil || !won || cur.State != approvalstate.StateHeld {
		t.Fatalf("approval pending->held = won %v state %q err %v", won, cur.State, err)
	}
	hs := w.heldStore(t)
	if err := hs.Put(w.ctx, w.at, runID, heldstate.State{
		PrevRunID:  runID,
		MJTI:       mjti,
		ApprovalID: approvalID,
		Tool:       "write_note",
		ActionHash: actionHash,
		Arguments:  json.RawMessage(`{"title":"test"}`),
		HeldUntil:  time.Now().Add(time.Hour).Unix(),
	}); err != nil {
		t.Fatalf("heldstate.Put: %v", err)
	}
	return approvalKey, hs
}

func (w *cancelWorld) runRecord(t *testing.T, runID string) runrecord.Record {
	t.Helper()
	rec, err := w.records.Get(w.ctx, w.tk, runID)
	if err != nil {
		t.Fatalf("records.Get(%s): %v", runID, err)
	}
	return rec
}

func (w *cancelWorld) approvalRecord(t *testing.T, key string) approvalstate.Record {
	t.Helper()
	rec, err := w.approvals.Get(w.ctx, key)
	if err != nil {
		t.Fatalf("approvals.Get: %v", err)
	}
	return rec
}

// waitRunCancelled waits until the run's workflow output reports the cancelled
// terminal error and its durable record is in state cancelled.
func (w *cancelWorld) waitRunCancelled(t *testing.T, runID string) {
	t.Helper()
	deadline := time.Now().Add(45 * time.Second)
	for {
		var out agent.RunOutput
		err := w.ing.WorkflowOutput(w.ctx, "Run", runID, &out)
		if err == nil {
			t.Fatalf("run %s finished with output %+v, want cancelled", runID, out)
		}
		var httpErr *restatex.HTTPError
		if !errors.As(err, &httpErr) || (httpErr.Status != 470 && httpErr.Status != http.StatusNotFound) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("run %s did not finish: %v", runID, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	waitRunState(w.ctx, t, w.records, w.tk, runID, runrecord.StateCancelled)
}

func (w *cancelWorld) waitRunOutput(t *testing.T, runID string) agent.RunOutput {
	t.Helper()
	var out agent.RunOutput
	if err := waitWorkflowOutput(w.ctx, t, w.ing, runID, &out); err != nil {
		t.Fatalf("WorkflowOutput: %v", err)
	}
	return out
}

func TestCancelNextStep(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	var modelCalls atomic.Int32
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseFn := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(releaseFn)
	tool := &appNoopTool{started: started, release: release}
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 10,
		regTools: []tools.Tool{tool},
		script: func(n int32) []string {
			modelCalls.Add(1)
			if n == 1 {
				return toolCall("noop", "{}")
			}
			return text("done")
		},
	})
	mjti := w.newMJTI()
	runID := w.start(mjti)
	select {
	case <-started:
	case <-w.ctx.Done():
		t.Fatalf("tool never started: %v", w.ctx.Err())
	}
	res, err := w.applyCancel(w.ctx, w.controlA, mjti, 1)
	if err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("cancel = %v, %v; want applied", res, err)
	}
	releaseFn()
	w.waitRunCancelled(t, runID)
	if got := modelCalls.Load(); got != 1 {
		t.Errorf("model calls = %d, want 1: the cancel applies at the next step", got)
	}
	if got := tool.calls.Load(); got != 1 {
		t.Errorf("tool calls = %d, want 1", got)
	}
	if rec := w.runRecord(t, runID); rec.State != runrecord.StateCancelled {
		t.Errorf("run record state = %q, want cancelled", rec.State)
	}
	evs := replayEvents(w.ctx, t, w.js, runID)
	if last := evs[len(evs)-1]; last.Type != events.RunError || string(last.Payload) != `{"message":"cancelled by user"}` {
		t.Errorf("last event = %q %s, want cancelled RUN_ERROR", last.Type, last.Payload)
	}
}

func TestCancelWhileAwaitingApproval(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	tool := &approvalTool{}
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 600,
		regTools: []tools.Tool{tool},
		script: func(n int32) []string {
			if n == 1 {
				return toolCall("write_note", `{"title":"test"}`)
			}
			return text("done")
		},
	})
	mjti := w.newMJTI()
	runID := w.start(mjti)
	asked := waitApprovalRequest(w.ctx, t, w.js, runID)
	res, err := w.applyCancel(w.ctx, w.controlA, mjti, 1)
	if err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("cancel = %v, %v; want applied", res, err)
	}
	w.waitRunCancelled(t, runID)
	approvalKey, err := approvalstate.Key(w.tk, runID, asked.ApprovalID)
	if err != nil {
		t.Fatalf("approvalstate.Key: %v", err)
	}
	if rec := w.approvalRecord(t, approvalKey); rec.State != approvalstate.StateCancelled {
		t.Errorf("approval state = %q, want cancelled", rec.State)
	}
	if got := tool.calls.Load(); got != 0 {
		t.Errorf("approved tool ran %d times, want 0", got)
	}
	if evs := replayEvents(w.ctx, t, w.js, runID); !hasResolved(evs, asked.ApprovalID, false, "cancelled") {
		t.Errorf("events lack approval.resolved cancelled")
	}
}

func TestCancelBeforeApprovalResolvedToolNeverRuns(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	tool := &approvalTool{}
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 600,
		regTools: []tools.Tool{tool},
		script: func(n int32) []string {
			if n == 1 {
				return toolCall("write_note", `{"title":"test"}`)
			}
			return text("done")
		},
	})
	mjti := w.newMJTI()
	runID := w.start(mjti)
	asked := waitApprovalRequest(w.ctx, t, w.js, runID)
	res, err := w.applyCancel(w.ctx, w.controlA, mjti, 1)
	if err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("cancel = %v, %v; want applied", res, err)
	}
	now := time.Now()
	raw := w.app.SignApproval(map[string]any{
		"tenant": "t1", "thread": "s1", "mjti": mjti,
		"run": runID, "approval": asked.ApprovalID, "action_hash": asked.ActionHash,
		"approver": destructiveApprover, "decision": "approve", "confirmation": "",
		"jti": fmt.Sprintf("approval_%d", now.UnixNano()),
		"iat": now.Unix(), "exp": now.Unix() + 300,
	})
	_, err = w.runs.Approve(w.ctx, connect.NewRequest(&v1.ApproveRequest{
		RunId:       runID,
		ApprovalId:  asked.ApprovalID,
		Approved:    true,
		AppApproval: raw,
	}))
	if connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Errorf("Approve after cancel code = %v, want FailedPrecondition (err: %v)", connect.CodeOf(err), err)
	}
	w.waitRunCancelled(t, runID)
	if got := tool.calls.Load(); got != 0 {
		t.Errorf("write_note ran %d times, want 0", got)
	}
	approvalKey, err := approvalstate.Key(w.tk, runID, asked.ApprovalID)
	if err != nil {
		t.Fatalf("approvalstate.Key: %v", err)
	}
	if rec := w.approvalRecord(t, approvalKey); rec.State != approvalstate.StateCancelled {
		t.Errorf("approval state = %q, want cancelled", rec.State)
	}
}

func TestCancelThenTimeoutDoesNotHold(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	tool := &approvalTool{}
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 1,
		holdSecs: 600,
		regTools: []tools.Tool{tool},
		script: func(n int32) []string {
			if n == 1 {
				return toolCall("write_note", `{"title":"test"}`)
			}
			return text("done")
		},
	})
	mjti := w.newMJTI()
	runID := w.start(mjti)
	asked := waitApprovalRequest(w.ctx, t, w.js, runID)
	res, err := w.applyCancel(w.ctx, w.controlA, mjti, 1)
	if err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("cancel = %v, %v; want applied", res, err)
	}
	w.waitRunCancelled(t, runID)
	approvalKey, err := approvalstate.Key(w.tk, runID, asked.ApprovalID)
	if err != nil {
		t.Fatalf("approvalstate.Key: %v", err)
	}
	if rec := w.approvalRecord(t, approvalKey); rec.State != approvalstate.StateCancelled {
		t.Errorf("approval state = %q, want cancelled (never held)", rec.State)
	}
	if rec := w.runRecord(t, runID); rec.State != runrecord.StateCancelled {
		t.Errorf("run state = %q, want cancelled (never held)", rec.State)
	}
	hs := w.heldStore(t)
	if _, err := hs.Peek(w.ctx, w.at, runID, time.Now()); !errors.Is(err, heldstate.ErrExpired) {
		t.Errorf("held state peek = %v, want ErrExpired: a cancelled run stores no held state", err)
	}
	if got := tool.calls.Load(); got != 0 {
		t.Errorf("write_note ran %d times, want 0", got)
	}
}

func TestCancelResolveCrashRecovers(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	tool := &approvalTool{}
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 600,
		regTools: []tools.Tool{tool},
		script: func(n int32) []string {
			if n == 1 {
				return toolCall("write_note", `{"title":"test"}`)
			}
			return text("done")
		},
	})
	mjti := w.newMJTI()
	runID := w.start(mjti)
	asked := waitApprovalRequest(w.ctx, t, w.js, runID)
	var attempts atomic.Int32
	restore := agent.SetAfterCancelApplyForTest(func() error {
		if attempts.Add(1) == 1 {
			return errors.New("simulated crash after the cancel record")
		}
		return nil
	})
	t.Cleanup(restore)
	if err := w.ing.Send(w.ctx, "AppControl", "", "Cancel", w.cancelInput(mjti, 1), nil); err != nil {
		t.Fatalf("send AppControl/Cancel: %v", err)
	}
	w.waitRunCancelled(t, runID)
	if attempts.Load() < 2 {
		t.Errorf("cancel handler attempts = %d, want at least 2 (Restate retried after the crash)", attempts.Load())
	}
	approvalKey, err := approvalstate.Key(w.tk, runID, asked.ApprovalID)
	if err != nil {
		t.Fatalf("approvalstate.Key: %v", err)
	}
	if rec := w.approvalRecord(t, approvalKey); rec.State != approvalstate.StateCancelled {
		t.Errorf("approval state = %q, want cancelled after retry", rec.State)
	}
	if got := tool.calls.Load(); got != 0 {
		t.Errorf("write_note ran %d times, want 0", got)
	}
	if rec := w.runRecord(t, runID); rec.State != runrecord.StateCancelled {
		t.Errorf("run state = %q, want cancelled", rec.State)
	}
}

func TestCancelAfterFinish(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := newCancelWorld(t, cancelWorldOpts{waitSecs: 10})
	mjti := w.newMJTI()
	runID := w.start(mjti)
	out := w.waitRunOutput(t, runID)
	if out.StopReason != "final" {
		t.Fatalf("StopReason = %q, want final", out.StopReason)
	}
	if rec := w.runRecord(t, runID); rec.State != runrecord.StateFinished {
		t.Fatalf("run state = %q, want finished", rec.State)
	}
	res, err := w.applyCancel(w.ctx, w.controlA, mjti, 1)
	if err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_STALE {
		t.Fatalf("cancel after finish = %v, %v; want stale", res, err)
	}
	if cancelled, err := w.store.Cancelled(w.ctx, w.tk, w.at, mjti, time.Now()); err != nil || cancelled {
		t.Errorf("cancel record after stale = %v, %v; want no cancel written", cancelled, err)
	}
}

func TestCancelFinalRunStale(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	tool := &approvalTool{}
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 600,
		regTools: []tools.Tool{tool},
		script: func(n int32) []string {
			if n == 1 {
				return toolCall("write_note", `{"title":"test"}`)
			}
			return text("done")
		},
	})
	mjti := w.newMJTI()
	runID := w.start(mjti)
	waitApprovalRequest(w.ctx, t, w.js, runID)
	res, err := w.applyCancel(w.ctx, w.controlA, mjti, 1)
	if err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("first cancel = %v, %v; want applied", res, err)
	}
	w.waitRunCancelled(t, runID)
	res, err = w.applyCancel(w.ctx, w.controlA, mjti, 2)
	if err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_STALE {
		t.Fatalf("cancel on cancelled run = %v, %v; want stale", res, err)
	}
}

func TestCancelBeforeStart(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := newCancelWorld(t, cancelWorldOpts{waitSecs: 10})
	mjti := w.newMJTI()
	token := w.messageToken(mjti, "hi")
	res, err := w.applyCancel(w.ctx, w.controlA, mjti, 1)
	if err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("cancel before start = %v, %v; want applied", res, err)
	}
	if _, err := w.sendMessage(w.gwA, token); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("SendMessage for a cancelled mjti code = %v, want FailedPrecondition (err: %v)", connect.CodeOf(err), err)
	}
	if _, err := w.records.RunForMJTI(w.ctx, w.tk, w.at, mjti); !errors.Is(err, runrecord.ErrNotFound) {
		t.Errorf("RunForMJTI after refused send = %v, want ErrNotFound: no run may start", err)
	}
}

func TestCancelSeenAcrossGateways(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := newCancelWorld(t, cancelWorldOpts{waitSecs: 10})
	mjti := w.newMJTI()
	token := w.messageToken(mjti, "hi")
	// Gateway A applies the cancel; gateway B is a second gateway instance
	// sharing the store. It has no watcher state of its own and must still
	// refuse the message from the authoritative KV record.
	res, err := w.applyCancel(w.ctx, w.controlA, mjti, 1)
	if err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("gateway A cancel = %v, %v; want applied", res, err)
	}
	if _, err := w.sendMessage(w.gwB, token); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("gateway B SendMessage code = %v, want FailedPrecondition (err: %v)", connect.CodeOf(err), err)
	}
	if _, err := w.records.RunForMJTI(w.ctx, w.tk, w.at, mjti); !errors.Is(err, runrecord.ErrNotFound) {
		t.Errorf("RunForMJTI after gateway B refusal = %v, want ErrNotFound", err)
	}
}

func TestCancelDuplicate(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := newCancelWorld(t, cancelWorldOpts{waitSecs: 10})
	mjti := w.newMJTI()
	res, err := w.applyCancel(w.ctx, w.controlA, mjti, 1)
	if err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("first cancel = %v, %v; want applied", res, err)
	}
	res, err = w.applyCancel(w.ctx, w.controlA, mjti, 1)
	if err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_STALE {
		t.Fatalf("duplicate cancel = %v, %v; want stale", res, err)
	}
}

func TestCancelResignedDuplicateStale(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := newCancelWorld(t, cancelWorldOpts{waitSecs: 10})
	mjti := w.newMJTI()
	res, err := w.applyCancel(w.ctx, w.controlA, mjti, 1)
	if err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("first cancel = %v, %v; want applied", res, err)
	}
	// A fresh command with the same seq and a new jti must be answered stale by
	// the handler's CAS, not with a cached applied result.
	res, err = w.applyCancel(w.ctx, w.controlA, mjti, 1)
	if err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_STALE {
		t.Fatalf("re-signed duplicate cancel = %v, %v; want stale", res, err)
	}
}

func TestCancelHandlerCompletesWithoutRun(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := newCancelWorld(t, cancelWorldOpts{waitSecs: 10})
	mjti := w.newMJTI()
	token := w.messageToken(mjti, "hi")
	var result appcontrols.Result
	if err := w.ing.Call(w.ctx, "AppControl", "", "Cancel", w.cancelInput(mjti, 1), &result); err != nil {
		t.Fatalf("AppControl/Cancel: %v", err)
	}
	if result != appcontrols.Applied {
		t.Fatalf("Cancel result = %q, want applied", result)
	}
	if cancelled, err := w.store.Cancelled(w.ctx, w.tk, w.at, mjti, time.Now()); err != nil || !cancelled {
		t.Fatalf("Cancelled after handler = %v, %v; want true", cancelled, err)
	}
	if _, err := w.sendMessage(w.gwA, token); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("SendMessage for early-cancelled mjti code = %v, want FailedPrecondition (err: %v)", connect.CodeOf(err), err)
	}
}

func TestCancelIndexWithoutRunTerminal(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := newCancelWorld(t, cancelWorldOpts{waitSecs: 10})
	mjti := w.newMJTI()
	token := w.messageToken(mjti, "hi")
	if err := w.records.PutMJTIIndex(w.ctx, w.tk, w.at, mjti, "indexed_run"); err != nil {
		t.Fatalf("PutMJTIIndex: %v", err)
	}
	res, err := w.applyCancel(w.ctx, w.controlA, mjti, 1)
	if err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("cancel with index and no run = %v, %v; want applied", res, err)
	}
	if cancelled, err := w.store.Cancelled(w.ctx, w.tk, w.at, mjti, time.Now()); err != nil || !cancelled {
		t.Fatalf("Cancelled = %v, %v; want true", cancelled, err)
	}
	if _, err := w.records.Get(w.ctx, w.tk, "indexed_run"); !errors.Is(err, runrecord.ErrNotFound) {
		t.Errorf("run record = %v, want ErrNotFound", err)
	}
	if _, err := w.sendMessage(w.gwA, token); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("SendMessage after early cancel code = %v, want FailedPrecondition (err: %v)", connect.CodeOf(err), err)
	}
}

func TestCancelHandlerFinishedRunStale(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := newCancelWorld(t, cancelWorldOpts{waitSecs: 10})
	mjti := w.newMJTI()
	w.seedRun(t, "finished_run", mjti, runrecord.StateFinished, "")
	var result appcontrols.Result
	if err := w.ing.Call(w.ctx, "AppControl", "", "Cancel", w.cancelInput(mjti, 1), &result); err != nil {
		t.Fatalf("AppControl/Cancel: %v", err)
	}
	if result != appcontrols.Stale {
		t.Fatalf("Cancel on finished run = %q, want stale", result)
	}
	if cancelled, err := w.store.Cancelled(w.ctx, w.tk, w.at, mjti, time.Now()); err != nil || cancelled {
		t.Errorf("Cancelled = %v, %v; want false (nothing written for stale)", cancelled, err)
	}
}

func TestCancelBetweenCheckAndStart(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	var modelCalls atomic.Int32
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 10,
		script: func(int32) []string {
			modelCalls.Add(1)
			return text("done")
		},
		// The model policy would stop this run at start; the cancelled start
		// check runs first and the run ends cancelled, not policy.
		configureSettings: func(s *appauth.Settings) {
			s.ModelPolicy = appauth.ModelPolicy{AllowedClasses: []string{"MODEL_CLASS_PUBLIC"}}
		},
	})
	mjti := w.newMJTI()
	var once sync.Once
	w.sender.beforeSend = func(ctx context.Context) error {
		var err error
		once.Do(func() {
			_, err = w.store.ApplyCancel(ctx, w.tk, w.at, w.cancelStoreCommand(mjti, 1), time.Now().UTC())
		})
		return err
	}
	runID := w.start(mjti)
	w.waitRunCancelled(t, runID)
	if got := modelCalls.Load(); got != 0 {
		t.Errorf("model calls = %d, want 0: the run-start cancel check stops the run", got)
	}
	if rec := w.runRecord(t, runID); rec.State != runrecord.StateCancelled {
		t.Errorf("run state = %q, want cancelled", rec.State)
	}
}

func TestCancelCheckErrorNotRecordedAsCancel(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseFn := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(releaseFn)
	tool := &appNoopTool{}
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 10,
		regTools: []tools.Tool{tool},
		script: func(n int32) []string {
			if n == 1 {
				entered <- struct{}{}
				<-release
				return toolCall("noop", "{}")
			}
			return text("done")
		},
	})
	mjti := w.newMJTI()
	runID := w.start(mjti)
	select {
	case <-entered:
	case <-w.ctx.Done():
		t.Fatalf("model call never started: %v", w.ctx.Err())
	}
	w.runStore.fail.Store(true)
	releaseFn()
	out := w.waitRunOutput(t, runID)
	if out.StopReason != "controls_unavailable" {
		t.Errorf("StopReason = %q, want controls_unavailable", out.StopReason)
	}
	if rec := w.runRecord(t, runID); rec.State == runrecord.StateCancelled {
		t.Errorf("run state = cancelled after a control read error; want not cancelled")
	}
	if got := w.runStore.fails.Load(); got < 3 {
		t.Errorf("failed cancel reads = %d, want 3 retries", got)
	}
	if cancelled, err := w.store.Cancelled(w.ctx, w.tk, w.at, mjti, time.Now()); err != nil || cancelled {
		t.Errorf("Cancelled = %v, %v; want false (a read error is not a cancel)", cancelled, err)
	}
	if got := tool.calls.Load(); got != 0 {
		t.Errorf("tool calls = %d, want 0", got)
	}
}

func TestCancelRefusalCountedNoIds(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := newCancelWorld(t, cancelWorldOpts{waitSecs: 10})
	collect, restore := telemetry.InstallTestMetricReader()
	defer restore()

	for i := 0; i < 2; i++ {
		mjti := w.newMJTI()
		token := w.messageToken(mjti, "hi")
		res, err := w.applyCancel(w.ctx, w.controlA, mjti, 1)
		if err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
			t.Fatalf("cancel %d = %v, %v; want applied", i, res, err)
		}
		_, err = w.sendMessage(w.gwA, token)
		if connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Fatalf("SendMessage %d code = %v, want FailedPrecondition (err: %v)", i, connect.CodeOf(err), err)
		}
		if err != nil && (strings.Contains(err.Error(), mjti) || strings.Contains(err.Error(), "s1")) {
			t.Errorf("refusal error names an id: %v", err)
		}
	}
	var total int64
	for _, p := range collect() {
		if p.Name != "agentruntime.app.refusals" || p.Labels["reason"] != "cancelled" {
			continue
		}
		total += p.Value
		if len(p.Labels) != 3 || p.Labels["app"] != "app" || p.Labels["typ"] != "run" {
			t.Errorf("cancelled refusal labels = %v, want only app, typ and reason", p.Labels)
		}
	}
	if total != 2 {
		t.Errorf("cancelled refusals = %d, want 2", total)
	}
}

func TestCancelHeldRun(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := newCancelWorld(t, cancelWorldOpts{waitSecs: 10})
	mjti := w.newMJTI()
	runID := "held_run_1"
	approvalID := "aw_held_1"
	approvalKey, _ := w.seedHeldRun(t, runID, mjti, approvalID)
	res, err := w.applyCancel(w.ctx, w.controlA, mjti, 1)
	if err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("cancel held run = %v, %v; want applied", res, err)
	}
	if rec := w.approvalRecord(t, approvalKey); rec.State != approvalstate.StateCancelled {
		t.Errorf("approval state = %q, want cancelled", rec.State)
	}
}

func TestCancelHeldRunDecidedStale(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := newCancelWorld(t, cancelWorldOpts{waitSecs: 10})
	mjti := w.newMJTI()
	runID := "held_run_2"
	approvalID := "aw_held_2"
	approvalKey, hs := w.seedHeldRun(t, runID, mjti, approvalID)
	won, cur, err := w.approvals.Transition(w.ctx, approvalKey,
		approvalstate.Record{State: approvalstate.StateHeld},
		approvalstate.Record{State: approvalstate.StateDecided, Decision: "approve", Approver: destructiveApprover, Author: "continuation:test"})
	if err != nil || !won || cur.State != approvalstate.StateDecided {
		t.Fatalf("held->decided: won %v state %q err %v", won, cur.State, err)
	}
	res, err := w.applyCancel(w.ctx, w.controlA, mjti, 1)
	if err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_STALE {
		t.Fatalf("cancel held decided run = %v, %v; want stale", res, err)
	}
	if rec := w.approvalRecord(t, approvalKey); rec.State != approvalstate.StateDecided {
		t.Errorf("approval state = %q, want decided unchanged", rec.State)
	}
	if _, err := hs.Peek(w.ctx, w.at, runID, time.Now()); err != nil {
		t.Errorf("held state was discarded on a stale cancel: %v", err)
	}
}

func TestCancelHeldRunDiscardsState(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := newCancelWorld(t, cancelWorldOpts{waitSecs: 10})
	mjti := w.newMJTI()
	runID := "held_run_3"
	approvalID := "aw_held_3"
	approvalKey, hs := w.seedHeldRun(t, runID, mjti, approvalID)
	res, err := w.applyCancel(w.ctx, w.controlA, mjti, 1)
	if err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("cancel held run = %v, %v; want applied", res, err)
	}
	if rec := w.approvalRecord(t, approvalKey); rec.State != approvalstate.StateCancelled {
		t.Errorf("approval state = %q, want cancelled", rec.State)
	}
	if _, err := hs.Peek(w.ctx, w.at, runID, time.Now()); !errors.Is(err, heldstate.ErrExpired) {
		t.Errorf("held state peek = %v, want ErrExpired after Discard", err)
	}
	if _, err := hs.Claim(w.ctx, w.at, runID, "continuation_test", time.Now()); !errors.Is(err, heldstate.ErrExpired) {
		t.Errorf("held state claim after cancel = %v, want ErrExpired: no continuation can claim it", err)
	}
	os, err := w.js.ObjectStore(w.ctx, "held-"+w.tk.String())
	if err != nil {
		t.Fatalf("ObjectStore: %v", err)
	}
	if _, err := os.GetInfo(w.ctx, w.at+"/"+runID); err == nil {
		t.Errorf("held object still present after cancel")
	}
}

func TestUndeliverableCancelApprovalStoreDown(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	restorePoll := agent.SetApprovalPollForTest(100*time.Millisecond, 400*time.Millisecond, 3)
	t.Cleanup(restorePoll)
	restoreDelivery := agent.SetApprovalDeliveryRetryForTest(1, 10*time.Millisecond, 10*time.Millisecond)
	t.Cleanup(restoreDelivery)
	collect, restoreMetrics := telemetry.InstallTestMetricReader()
	defer restoreMetrics()

	tool := &approvalTool{}
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 600,
		regTools: []tools.Tool{tool},
		script: func(n int32) []string {
			if n == 1 {
				return toolCall("write_note", `{"title":"test"}`)
			}
			return text("done")
		},
	})
	mjti := w.newMJTI()
	runID := w.start(mjti)
	asked := waitApprovalRequest(w.ctx, t, w.js, runID)
	approvalKey, err := approvalstate.Key(w.tk, runID, asked.ApprovalID)
	if err != nil {
		t.Fatalf("approvalstate.Key: %v", err)
	}
	w.reader.fail.Store(true)
	w.signals.failCancel.Store(true)
	if err := w.ing.Call(w.ctx, "Run", runID, "DeliveryExhausted",
		agent.ApprovalDeliveryExhausted{ApprovalID: asked.ApprovalID}, nil); err != nil {
		t.Fatalf("DeliveryExhausted: %v", err)
	}
	out := w.waitRunOutput(t, runID)
	if out.StopReason != "decision_delivery_failed" {
		t.Fatalf("StopReason = %q, want decision_delivery_failed", out.StopReason)
	}
	if rec := w.runRecord(t, runID); rec.State == runrecord.StateCancelled {
		t.Errorf("run state = cancelled; a store failure must not fail the run terminally as cancelled")
	}
	if got := w.signals.cancelCalls.Load(); got < 2 {
		t.Errorf("cancel transition attempts = %d, want 2 retries before giving up", got)
	}
	if rec := w.approvalRecord(t, approvalKey); rec.State != approvalstate.StatePending {
		t.Errorf("approval state = %q, want pending left for the sweeper", rec.State)
	}
	if got := tool.calls.Load(); got != 0 {
		t.Errorf("write_note ran %d times, want 0", got)
	}
	var count int64
	for _, p := range collect() {
		if p.Name == "agentruntime.app.refusals" && p.Labels["reason"] == "decision_delivery_failed" {
			count += p.Value
		}
	}
	if count != 1 {
		t.Errorf("decision_delivery_failed refusals = %d, want 1 (counted once in the journaled step)", count)
	}
}
