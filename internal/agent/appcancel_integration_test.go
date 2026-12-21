package agent_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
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
	"github.com/laenenai/agent-runtime/internal/authn/authtest"
	"github.com/laenenai/agent-runtime/internal/callerauth/callerauthtest"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/heldstate"
	"github.com/laenenai/agent-runtime/internal/keyring"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/runkeys"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/runsignals"
	"github.com/laenenai/agent-runtime/internal/sandbox/session"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
	"github.com/laenenai/agent-runtime/internal/toolauth"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// flakyRunSignals is the RunSignals object with one test switch: it can make
// every pending -> cancelled transition fail as if the approval store were
// down, while all other transitions pass through to the real store.
type flakyRunSignals struct {
	real        *runsignals.Object
	failCancel  atomic.Bool
	cancelCalls atomic.Int32
	// failHeldCancel makes every held -> cancelled transition answer
	// Unavailable (503), as an outbox that cannot seal its signals does.
	failHeldCancel  atomic.Bool
	heldCancelCalls atomic.Int32
	// failStopEnqueue makes every Enqueue carrying run_stopped answer
	// Unavailable (503).
	failStopEnqueue  atomic.Bool
	stopEnqueueCalls atomic.Int32
	// inputs are the JSON forms of every Transition input received.
	inputsMu sync.Mutex
	inputs   [][]byte
}

func (*flakyRunSignals) ServiceName() string { return "RunSignals" }

// TransitionInternal is the object's transition handler (the run and
// AppControl call it, and the signed gate forwards to it): the flaky checks,
// then the real TransitionInternal.
func (f *flakyRunSignals) TransitionInternal(ctx restate.ObjectContext, in runsignals.TransitionInput) (runsignals.TransitionResult, error) {
	return f.flaky(ctx, in, f.real.TransitionInternal)
}

// Rearm passes through to the real object.
func (f *flakyRunSignals) Rearm(ctx restate.ObjectContext, in runsignals.RearmInput) (approvalstate.Record, error) {
	return f.real.Rearm(ctx, in)
}

func (f *flakyRunSignals) flaky(ctx restate.ObjectContext, in runsignals.TransitionInput, next func(restate.ObjectContext, runsignals.TransitionInput) (runsignals.TransitionResult, error)) (runsignals.TransitionResult, error) {
	if raw, err := json.Marshal(in); err == nil {
		f.inputsMu.Lock()
		f.inputs = append(f.inputs, raw)
		f.inputsMu.Unlock()
	}
	if in.From == approvalstate.StatePending && in.To == approvalstate.StateCancelled && f.failCancel.Load() {
		f.cancelCalls.Add(1)
		return runsignals.TransitionResult{}, restate.TerminalErrorf("approval store is unavailable")
	}
	if in.From == approvalstate.StateHeld && in.To == approvalstate.StateCancelled && f.failHeldCancel.Load() {
		f.heldCancelCalls.Add(1)
		return runsignals.TransitionResult{}, restate.ToTerminalError(errors.New("the signal store is unavailable"),
			restate.WithErrorCode(http.StatusServiceUnavailable))
	}
	return next(ctx, in)
}

func (f *flakyRunSignals) Enqueue(ctx restate.ObjectContext, in runsignals.EnqueueInput) error {
	if f.failStopEnqueue.Load() {
		for _, sig := range in.Signals {
			if sig.Kind == runsignals.KindRunStopped {
				f.stopEnqueueCalls.Add(1)
				return restate.ToTerminalError(errors.New("the signal store is unavailable"),
					restate.WithErrorCode(http.StatusServiceUnavailable))
			}
		}
	}
	return f.real.Enqueue(ctx, in)
}

func (f *flakyRunSignals) Head(ctx restate.ObjectSharedContext) (runsignals.Head, error) {
	return f.real.Head(ctx)
}

func (f *flakyRunSignals) Ack(ctx restate.ObjectContext, in runsignals.AckInput) error {
	return f.real.Ack(ctx, in)
}

func (f *flakyRunSignals) Fail(ctx restate.ObjectContext, in runsignals.FailInput) error {
	return f.real.Fail(ctx, in)
}

func (f *flakyRunSignals) Drop(ctx restate.ObjectContext, in runsignals.DropInput) error {
	return f.real.Drop(ctx, in)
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
	// afterCall, when set, runs after a forwarded call returned and may
	// replace its result, so a test can lose a call's answer after it took
	// effect.
	afterCall func(service, handler string, err error) error
	// beforeCall, when set, runs before every forwarded call, so a test can
	// hold one call (a continuation's decision) at a chosen point.
	beforeCall func(service, handler string)
}

func (s *cancelWorldSender) Call(ctx context.Context, service, key, handler string, in, out any) error {
	if s.beforeCall != nil {
		s.beforeCall(service, handler)
	}
	if service == agent.ApprovalDeliveryGateServiceName {
		s.deliveries.Add(1)
		if s.dropDelivery.Load() {
			return nil
		}
	}
	if service == agent.ThreadGateServiceName && handler == "Send" && s.beforeSend != nil {
		if err := s.beforeSend(ctx); err != nil {
			return err
		}
	}
	err := s.ing.Call(ctx, service, key, handler, in, out)
	if s.afterCall != nil {
		return s.afterCall(service, handler, err)
	}
	return err
}

func (s *cancelWorldSender) ResolveAwakeable(ctx context.Context, id string, payload any) error {
	return s.ing.ResolveAwakeable(ctx, id, payload)
}

// CallIdempotent forwards to Call; the key is not modelled.
func (s *cancelWorldSender) CallIdempotent(ctx context.Context, service, key, handler, _ string, in, out any) error {
	return s.Call(ctx, service, key, handler, in, out)
}

type cancelWorldOpts struct {
	script            func(n int32) []string
	regTools          []tools.Tool
	waitSecs          uint32
	holdSecs          uint32
	configureSettings func(*appauth.Settings)
	lander            agent.Lander
	// signals seals and delivers run signals to the fake app (§17).
	signals bool
}

type cancelWorld struct {
	runIssuer  *authtest.Issuer
	t          *testing.T
	ctx        context.Context
	cancel     context.CancelFunc
	js         jetstream.JetStream
	ing        *restatex.Ingress
	app        *appfake.App
	reg        *appauth.Registry
	replay     authn.ReplayCache
	store      *appcontrols.Store
	runStore   *toggleCancelStore
	records    *runrecord.Store
	approvals  *approvalstate.Store
	reader     *toggleApprovalStore
	signals    *flakyRunSignals
	resolver   *lateResolver
	sender     *cancelWorldSender
	keys       keyring.KeyManager
	tk         tenancy.Key
	at         string
	threadKey  string
	settings   appauth.Settings
	caps       map[appauth.Capability]appauth.Endpoint
	gwA        threadsv1connect.ThreadServiceClient
	gwB        threadsv1connect.ThreadServiceClient
	controlA   v1connect.ControlServiceClient
	controlB   v1connect.ControlServiceClient
	runs       v1connect.RunServiceClient
	wf         *agent.RunWorkflow
	keysDown   *atomic.Bool
	mjtiSeq    int
	ctlSeq     int
	approveSeq int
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
	keysDown := &atomic.Bool{}
	var keys keyring.KeyManager = &toggleKeyManager{KeyManager: testenv.Keys(t), down: keysDown}

	script := opts.script
	if script == nil {
		script = func(int32) []string { return text("done") }
	}
	llmSrv := scriptedLiteLLM(t, script)
	w := &agent.RunWorkflow{
		AbandonKeys:  testAbandonKeys{},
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
		JS:           js,
		Keys:         keys,
		Lander:       opts.lander,
		Issuers: &scriptedIssuerSource{issuer: appauth.Issuer{
			Iss:          appTestIssuer,
			DeploymentID: appTestDeploymentID,
			Capabilities: caps,
		}},
	}
	defs := []restate.ServiceDefinition{
		restate.Reflect(w),
		restate.Reflect(&agent.ThreadObject{}),
		restate.Reflect(&agent.ThreadGate{Callers: callerauthtest.Verifier()}),
		restate.Reflect(&agent.ThreadIndexObject{}),
		restate.Reflect(signals),
		restate.Reflect(&runsignals.Gate{Callers: callerauthtest.Verifier()}),
		restate.Reflect(&agent.AppControl{Controls: store, Records: records, JS: js, Keys: keys, Callers: callerauthtest.Verifier()}),
		restate.Reflect(&agent.ApprovalDelivery{Approvals: approvals, Resolver: resolver}),
		restate.Reflect(&session.Object{NC: nc, JS: js, Keys: keys}),
		sandboxGate(),
		runGate(),
		approvalGate(),
	}
	if opts.signals {
		sealer := &runsignals.Sealer{JS: js, Keys: keys}
		signals.real.Sealer = sealer
		signals.real.Audit = true
		signals.real.InitialBackoff = 100 * time.Millisecond
		signals.real.MaxBackoff = 500 * time.Millisecond
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("signing key: %v", err)
		}
		defs = append(defs, restate.Reflect(&runsignals.AuditService{JS: js}))
		defs = append(defs, restate.Reflect(&runsignals.Delivery{
			Records:      records,
			Issuers:      reg,
			Signer:       toolauth.NewSigner(priv, "signals-kid"),
			DeploymentID: appTestDeploymentID,
			Sealer:       sealer,
		}))
	}
	ing := testenv.RestateEndpoint(t, defs...)
	w.Ingress = runtimeIngress(&ing)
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
	var owner agent.ThreadOwner
	if err := ing.Call(ctx, "ThreadIndex", at, "Claim", agent.ThreadOwner{Tenant: "t1", Thread: "s1"}, &owner); err != nil {
		t.Fatalf("ThreadIndex/Claim: %v", err)
	}
	var put agent.PutResult
	if err := ing.Call(ctx, "Thread", threadKey, "CreateThread", agent.CreateThreadInput{
		Settings:     settings,
		Capabilities: caps,
	}, &put); err != nil {
		t.Fatalf("CreateThread: %v", err)
	}

	replay := authn.NewMemoryReplayCache()
	sender := &cancelWorldSender{ing: &ing}
	// A run-token issuer for the app's issuer id, so a test can call the
	// token-authenticated RPCs (CancelRun) as the run's tenant.
	runIssuer, err := authtest.New()
	if err != nil {
		t.Fatalf("authtest.New: %v", err)
	}
	runJWKS, err := runIssuer.JWKS()
	if err != nil {
		t.Fatalf("run issuer JWKS: %v", err)
	}
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(runJWKS)
	}))
	t.Cleanup(jwksSrv.Close)
	cfg := apigw.Config{
		DevAuth:      true,
		JWKSURL:      jwksSrv.URL,
		Issuer:       appTestIssuer,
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
		runIssuer: runIssuer,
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
		wf:        w,
		keysDown:  keysDown,
	}
}

// toggleKeyManager is the world's key manager with a switch that makes every
// key operation fail, as a key-store outage would.
type toggleKeyManager struct {
	keyring.KeyManager
	down *atomic.Bool
}

func (k *toggleKeyManager) GenerateDEK(ctx context.Context, kek keyring.KEKID, id keyring.KeyID) (keyring.DEK, keyring.WrappedDEK, error) {
	if k.down.Load() {
		return keyring.DEK{}, keyring.WrappedDEK{}, errors.New("key store unavailable")
	}
	return k.KeyManager.GenerateDEK(ctx, kek, id)
}

func (k *toggleKeyManager) UnwrapDEK(ctx context.Context, w keyring.WrappedDEK) (keyring.DEK, error) {
	if k.down.Load() {
		return keyring.DEK{}, errors.New("key store unavailable")
	}
	return k.KeyManager.UnwrapDEK(ctx, w)
}

// cancelRunRPC cancels runID through the gateway's CancelRun RPC with a run
// token of the run's tenant (the tenant's own direct cancel).
func (w *cancelWorld) cancelRunRPC(ctx context.Context, t *testing.T, runID string) error {
	t.Helper()
	raw, err := w.runIssuer.Mint(authn.RunClaims{
		Issuer:  appTestIssuer,
		Subject: "u1",
		Tenant:  "t1",
		Space:   "sp1",
		Thread:  "s1",
		Label:   "internal",
		Roles:   []string{"member"},
	}, authtest.Options{})
	if err != nil {
		t.Fatalf("mint run token: %v", err)
	}
	req := connect.NewRequest(&v1.CancelRunRequest{RunId: runID})
	req.Header().Set("Authorization", "Bearer "+raw)
	_, err = w.runs.CancelRun(ctx, req)
	return err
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

// approveOnGateway signs and sends one approval through the real gateway, so
// the decision goes through RunSignals/Transition and the delivery path.
func (w *cancelWorld) approveOnGateway(ctx context.Context, runID, mjti string, asked approvalAsked) error {
	now := time.Now()
	w.approveSeq++
	raw := w.app.SignApproval(map[string]any{
		"tenant": "t1", "thread": "s1", "mjti": mjti,
		"run": runID, "approval": asked.ApprovalID, "action_hash": asked.ActionHash,
		"approver": destructiveApprover, "decision": "approve", "confirmation": "",
		"jti": fmt.Sprintf("approval_%d_%d", now.UnixNano(), w.approveSeq),
		"iat": now.Unix(), "exp": now.Unix() + 300,
	})
	_, err := w.runs.Approve(ctx, connect.NewRequest(&v1.ApproveRequest{
		RunId:       runID,
		ApprovalId:  asked.ApprovalID,
		Approved:    true,
		AppApproval: raw,
	}))
	return err
}

// waitRunPendingApprovalChange waits until the run record names a pending
// approval other than old and returns that new approval id.
func (w *cancelWorld) waitRunPendingApprovalChange(ctx context.Context, runID, old string) (string, error) {
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		rec, err := w.records.Get(ctx, w.tk, runID)
		if err == nil && rec.PendingApproval != "" && rec.PendingApproval != old {
			return rec.PendingApproval, nil
		}
		if err != nil && !errors.Is(err, runrecord.ErrNotFound) {
			return "", err
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(25 * time.Millisecond):
		}
	}
	return "", errors.New("run did not move to a new pending approval")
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
	asked := w.waitHeld(t, runID)
	if out := w.waitRunOutput(t, runID); out.StopReason != "awaiting_approval" {
		t.Fatalf("StopReason = %q, want awaiting_approval", out.StopReason)
	}
	approvalKey := w.approvalKey(t, runID, asked.ApprovalID)
	res, err := w.applyCancel(w.ctx, w.controlA, mjti, 1)
	if err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("cancel held run = %v, %v; want applied", res, err)
	}
	if rec := w.approvalRecord(t, approvalKey); rec.State != approvalstate.StateCancelled {
		t.Errorf("approval state = %q, want cancelled", rec.State)
	}
	if rec := w.runRecord(t, runID); rec.State != runrecord.StateCancelled {
		t.Errorf("run record state = %q, want cancelled", rec.State)
	}
}

// TestCancelBetweenHoldCASes proves a cancel landing between the approval's
// pending -> held CAS and the run record's running -> held CAS still wins: the
// run notices the cancel, records held -> cancelled, publishes cancelled and
// never publishes held or calls the Lander.
func TestCancelBetweenHoldCASes(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	lander := &recordingLander{}
	tool := &approvalTool{}
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 1,
		holdSecs: 600,
		regTools: []tools.Tool{tool},
		lander:   lander,
		script: func(n int32) []string {
			if n == 1 {
				return toolCall("write_note", `{"title":"test"}`)
			}
			return text("done")
		},
	})
	mjti := w.newMJTI()
	type betweenResult struct {
		approvalID string
		err        error
	}
	hookDone := make(chan betweenResult, 1)
	var once sync.Once
	restore := agent.SetBeforeHoldRecordCASForTest(func(approvalID string) error {
		once.Do(func() {
			res, err := w.applyCancel(w.ctx, w.controlA, mjti, 1)
			if err != nil {
				hookDone <- betweenResult{approvalID: approvalID, err: err}
				return
			}
			if res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
				hookDone <- betweenResult{approvalID: approvalID, err: fmt.Errorf("cancel between hold CASes = %v, want applied", res.GetResult())}
				return
			}
			hookDone <- betweenResult{approvalID: approvalID}
		})
		return nil
	})
	t.Cleanup(restore)
	runID := w.start(mjti)
	var got betweenResult
	select {
	case got = <-hookDone:
		if got.err != nil {
			t.Fatalf("between-CAS cancel: %v", got.err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the before-record-CAS hook never ran")
	}
	w.waitRunCancelled(t, runID)
	if got := tool.calls.Load(); got != 0 {
		t.Errorf("write_note ran %d times, want 0", got)
	}
	if got := len(lander.snapshot()); got != 0 {
		t.Errorf("Lander calls = %d, want 0 after the cancel", got)
	}
	approvalKey := w.approvalKey(t, runID, got.approvalID)
	if rec := w.approvalRecord(t, approvalKey); rec.State != approvalstate.StateCancelled {
		t.Errorf("approval state = %q, want cancelled", rec.State)
	}
	if rec := w.runRecord(t, runID); rec.State != runrecord.StateCancelled {
		t.Errorf("run record state = %q, want cancelled", rec.State)
	}
	if _, err := w.heldStore(t).Peek(w.ctx, w.at, runID, time.Now()); !errors.Is(err, heldstate.ErrExpired) {
		t.Errorf("held state Peek = %v, want ErrExpired after the cancel", err)
	}
	evs := resolvedEvents(w.ctx, t, w.js, runID)
	if !hasResolvedReason(evs, got.approvalID, "cancelled") {
		t.Errorf("events lack approval.resolved reason cancelled: %+v", evs)
	}
	if hasResolvedReason(evs, got.approvalID, "held") {
		t.Errorf("events published approval.resolved reason held after the cancel: %+v", evs)
	}
}

func TestCancelHeldRunDecidedStale(t *testing.T) {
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
	asked := w.waitHeld(t, runID)
	if out := w.waitRunOutput(t, runID); out.StopReason != "awaiting_approval" {
		t.Fatalf("StopReason = %q, want awaiting_approval", out.StopReason)
	}
	approvalKey := w.approvalKey(t, runID, asked.ApprovalID)
	hs := w.heldStore(t)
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
	asked := w.waitHeld(t, runID)
	if out := w.waitRunOutput(t, runID); out.StopReason != "awaiting_approval" {
		t.Fatalf("StopReason = %q, want awaiting_approval", out.StopReason)
	}
	approvalKey := w.approvalKey(t, runID, asked.ApprovalID)
	hs := w.heldStore(t)
	res, err := w.applyCancel(w.ctx, w.controlA, mjti, 1)
	if err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("cancel held run = %v, %v; want applied", res, err)
	}
	if rec := w.approvalRecord(t, approvalKey); rec.State != approvalstate.StateCancelled {
		t.Errorf("approval state = %q, want cancelled", rec.State)
	}
	if rec := w.runRecord(t, runID); rec.State != runrecord.StateCancelled {
		t.Errorf("run record state = %q, want cancelled", rec.State)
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

func TestCancelRacesIntoHeld(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := newCancelWorld(t, cancelWorldOpts{waitSecs: 10})
	mjti := w.newMJTI()
	runID := "race_held_run"
	approvalID := "aw_race_held"
	w.seedRun(t, runID, mjti, runrecord.StateRunning, approvalID)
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
	hs := w.heldStore(t)
	var once sync.Once
	raceErr := make(chan error, 1)
	restore := agent.SetBeforeCancelApprovalCancelForTest(func(got string) error {
		once.Do(func() {
			if got != approvalID {
				raceErr <- fmt.Errorf("hook approval = %q, want %q", got, approvalID)
				return
			}
			won, cur, err := w.approvals.Transition(w.ctx, approvalKey,
				approvalstate.Record{State: approvalstate.StatePending},
				approvalstate.Record{State: approvalstate.StateHeld, Author: "run:" + runID})
			if err != nil || !won || cur.State != approvalstate.StateHeld {
				raceErr <- fmt.Errorf("approval pending->held: won %v state %q: %w", won, cur.State, err)
				return
			}
			won, err = w.records.SetState(w.ctx, w.tk, runID, runrecord.StateRunning, runrecord.StateHeld)
			if err != nil || !won {
				raceErr <- fmt.Errorf("run running->held: won %v: %w", won, err)
				return
			}
			if err := hs.Put(w.ctx, w.at, runID, heldstate.State{
				PrevRunID:  runID,
				MJTI:       mjti,
				ApprovalID: approvalID,
				Tool:       "write_note",
				ActionHash: actionHash,
				Arguments:  json.RawMessage(`{"title":"test"}`),
				HeldUntil:  time.Now().Add(time.Hour).Unix(),
			}); err != nil {
				raceErr <- fmt.Errorf("heldstate.Put: %w", err)
				return
			}
			raceErr <- nil
		})
		return nil
	})
	t.Cleanup(restore)

	res, err := w.applyCancel(w.ctx, w.controlA, mjti, 1)
	if err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("cancel racing into held = %v, %v; want applied", res, err)
	}
	select {
	case err := <-raceErr:
		if err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatal("before-cancel approval hook was not called")
	}
	if rec := w.approvalRecord(t, approvalKey); rec.State != approvalstate.StateCancelled {
		t.Errorf("approval state = %q, want cancelled", rec.State)
	}
	if _, err := hs.Peek(w.ctx, w.at, runID, time.Now()); !errors.Is(err, heldstate.ErrExpired) {
		t.Errorf("held state peek = %v, want ErrExpired after the racing cancel", err)
	}
	if _, err := hs.Claim(w.ctx, w.at, runID, "continuation_race", time.Now()); !errors.Is(err, heldstate.ErrExpired) {
		t.Errorf("held state claim after racing cancel = %v, want ErrExpired", err)
	}
}

func TestApproveThenCancelAnswersMatchOutcome(t *testing.T) {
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
	approvalKey, err := approvalstate.Key(w.tk, runID, asked.ApprovalID)
	if err != nil {
		t.Fatalf("approvalstate.Key: %v", err)
	}
	var once sync.Once
	approveResult := make(chan error, 1)
	restore := agent.SetBeforeCancelApprovalCancelForTest(func(got string) error {
		if got != asked.ApprovalID {
			approveResult <- fmt.Errorf("hook approval = %q, want %q", got, asked.ApprovalID)
			return nil
		}
		once.Do(func() {
			approveResult <- w.approveOnGateway(w.ctx, runID, mjti, asked)
		})
		return nil
	})
	t.Cleanup(restore)

	res, err := w.applyCancel(w.ctx, w.controlA, mjti, 1)
	if err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("cancel after Approve = %v, %v; want applied", res, err)
	}
	select {
	case err := <-approveResult:
		if err != nil {
			t.Fatalf("Approve = %v, want success", err)
		}
	default:
		t.Fatal("before-cancel approval hook was not called")
	}
	w.waitRunCancelled(t, runID)
	if got := tool.calls.Load(); got != 0 {
		t.Errorf("write_note ran %d times, want 0: the cancel ends the run before the approved tool", got)
	}
	if rec := w.approvalRecord(t, approvalKey); rec.State != approvalstate.StateDecided {
		t.Errorf("approval state = %q, want decided (Approve won the record)", rec.State)
	}
}

func TestCancelCancelsNewPendingApprovalAfterLookup(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	tool := &approvalTool{}
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 600,
		regTools: []tools.Tool{tool},
		script: func(n int32) []string {
			if n <= 2 {
				return toolCall("write_note", fmt.Sprintf(`{"title":"test-%d"}`, n))
			}
			return text("done")
		},
	})
	mjti := w.newMJTI()
	runID := w.start(mjti)
	first := waitApprovalRequest(w.ctx, t, w.js, runID)
	type hookResult struct {
		approvalID string
		err        error
	}
	hookOut := make(chan hookResult, 1)
	var once sync.Once
	restore := agent.SetBeforeCancelApplyForTest(func() error {
		once.Do(func() {
			if err := w.approveOnGateway(w.ctx, runID, mjti, first); err != nil {
				hookOut <- hookResult{err: fmt.Errorf("Approve: %w", err)}
				return
			}
			second, err := w.waitRunPendingApprovalChange(w.ctx, runID, first.ApprovalID)
			hookOut <- hookResult{approvalID: second, err: err}
		})
		return nil
	})
	t.Cleanup(restore)

	res, err := w.applyCancel(w.ctx, w.controlA, mjti, 1)
	if err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("cancel with new pending approval = %v, %v; want applied", res, err)
	}
	var out hookResult
	select {
	case out = <-hookOut:
	default:
		t.Fatal("before-apply hook was not called")
	}
	if out.err != nil {
		t.Fatal(out.err)
	}
	if out.approvalID == "" || out.approvalID == first.ApprovalID {
		t.Fatalf("second approval = %q, want a new approval id", out.approvalID)
	}
	w.waitRunCancelled(t, runID)
	if got := tool.calls.Load(); got != 1 {
		t.Errorf("write_note ran %d times, want 1: the first approved call ran, the second did not", got)
	}
	firstKey, err := approvalstate.Key(w.tk, runID, first.ApprovalID)
	if err != nil {
		t.Fatalf("approvalstate.Key(first): %v", err)
	}
	if rec := w.approvalRecord(t, firstKey); rec.State != approvalstate.StateDecided {
		t.Errorf("first approval state = %q, want decided", rec.State)
	}
	secondKey, err := approvalstate.Key(w.tk, runID, out.approvalID)
	if err != nil {
		t.Fatalf("approvalstate.Key(second): %v", err)
	}
	if rec := w.approvalRecord(t, secondKey); rec.State != approvalstate.StateCancelled {
		t.Errorf("second approval state = %q, want cancelled", rec.State)
	}
}

func TestCancelInvalidBindingTerminal(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := newCancelWorld(t, cancelWorldOpts{waitSecs: 10})
	mjti := w.newMJTI()
	in := w.cancelInput(mjti, 1)
	in.AT = "bad.thread"
	var result appcontrols.Result
	err := w.ing.Call(w.ctx, "AppControl", "", "Cancel", in, &result)
	var httpErr *restatex.HTTPError
	if !errors.As(err, &httpErr) {
		t.Fatalf("AppControl/Cancel bad binding error = %v, want *restatex.HTTPError", err)
	}
	if httpErr.Status != 400 {
		t.Errorf("bad binding ingress status = %d, want 400", httpErr.Status)
	}
}

func TestCancelPurgedRecordTerminal(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := newCancelWorld(t, cancelWorldOpts{waitSecs: 10})
	mjti := w.newMJTI()
	res, err := w.applyCancel(w.ctx, w.controlA, mjti, 1)
	if err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("first cancel = %v, %v; want applied", res, err)
	}
	kv, err := w.js.KeyValue(w.ctx, natsx.KVAppCancels)
	if err != nil {
		t.Fatalf("KeyValue(controls): %v", err)
	}
	if err := kv.Purge(w.ctx, appcontrols.CancelKey(w.tk, w.at, mjti)); err != nil {
		t.Fatalf("Purge: %v", err)
	}
	_, err = w.applyCancel(w.ctx, w.controlA, mjti, 2)
	if connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("cancel after purge code = %v, want FailedPrecondition (err: %v)", connect.CodeOf(err), err)
	}
}

func TestCancelUndecodableRecordsTerminal(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := newCancelWorld(t, cancelWorldOpts{waitSecs: 10})
	t.Run("run record", func(t *testing.T) {
		mjti := w.newMJTI()
		runID := "corrupt_run_record"
		if err := w.records.PutMJTIIndex(w.ctx, w.tk, w.at, mjti, runID); err != nil {
			t.Fatalf("PutMJTIIndex: %v", err)
		}
		key, err := runrecord.Key(w.tk, runID)
		if err != nil {
			t.Fatalf("runrecord.Key: %v", err)
		}
		runsKV, err := w.js.KeyValue(w.ctx, runrecord.BucketRuns)
		if err != nil {
			t.Fatalf("KeyValue(runs): %v", err)
		}
		if _, err := runsKV.Put(w.ctx, key, []byte("not a run record")); err != nil {
			t.Fatalf("Put corrupt run record: %v", err)
		}
		_, err = w.applyCancel(w.ctx, w.controlA, mjti, 1)
		if connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Fatalf("cancel with undecodable run record code = %v, want FailedPrecondition (err: %v)", connect.CodeOf(err), err)
		}
	})
	t.Run("cancel record", func(t *testing.T) {
		mjti := w.newMJTI()
		ky, err := w.js.KeyValue(w.ctx, natsx.KVAppCancels)
		if err != nil {
			t.Fatalf("KeyValue(controls): %v", err)
		}
		if _, err := ky.Put(w.ctx, appcontrols.CancelKey(w.tk, w.at, mjti), []byte("not a cancel record")); err != nil {
			t.Fatalf("Put corrupt cancel record: %v", err)
		}
		_, err = w.applyCancel(w.ctx, w.controlA, mjti, 1)
		if connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Fatalf("cancel with undecodable cancel record code = %v, want FailedPrecondition (err: %v)", connect.CodeOf(err), err)
		}
	})
}

func TestSweeperToleratesStalePendingField(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	restorePoll := agent.SetApprovalPollForTest(100*time.Millisecond, 400*time.Millisecond, 3)
	t.Cleanup(restorePoll)
	restoreDelivery := agent.SetApprovalDeliveryRetryForTest(1, 10*time.Millisecond, 10*time.Millisecond)
	t.Cleanup(restoreDelivery)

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
	w.reader.fail.Store(true)
	w.signals.failCancel.Store(true)
	if err := testenv.RelayCall(w.ctx, w.ing, testenv.RelayWorkflow, "Run", runID, "DeliveryExhausted",
		agent.ApprovalDeliveryExhausted{ApprovalID: asked.ApprovalID}, nil); err != nil {
		t.Fatalf("DeliveryExhausted: %v", err)
	}
	out := w.waitRunOutput(t, runID)
	if out.StopReason != "decision_delivery_failed" {
		t.Fatalf("StopReason = %q, want decision_delivery_failed", out.StopReason)
	}
	rec := w.runRecord(t, runID)
	if rec.State != runrecord.StateFinished || rec.PendingApproval == "" {
		t.Fatalf("run record = %+v, want finished with the stale pending field left by the undeliverable path", rec)
	}
	// The cancel sweeper and the held-state sweeper both tolerate the stale
	// pending field: they neither fail on it nor keep expired records because
	// of it.
	expiredMJTI := w.newMJTI()
	if _, err := w.store.ApplyCancel(w.ctx, w.tk, w.at, w.cancelStoreCommand(expiredMJTI, 1), time.Now().UTC()); err != nil {
		t.Fatalf("ApplyCancel for sweeper: %v", err)
	}
	removedCancels, err := w.store.SweepCancels(w.ctx, time.Now().Add(appcontrols.CancelWindow+time.Hour))
	if err != nil {
		t.Fatalf("SweepCancels with stale pending field: %v", err)
	}
	if removedCancels != 1 {
		t.Errorf("SweepCancels removed %d, want 1", removedCancels)
	}
	hs := w.heldStore(t)
	if err := hs.Put(w.ctx, w.at, runID, heldstate.State{
		PrevRunID:  runID,
		MJTI:       mjti,
		ApprovalID: asked.ApprovalID,
		Tool:       "write_note",
		HeldUntil:  time.Now().Add(-2 * time.Hour).Unix(),
	}); err != nil {
		t.Fatalf("heldstate.Put: %v", err)
	}
	removedHeld, err := hs.Sweep(w.ctx, time.Now())
	if err != nil {
		t.Fatalf("heldstate.Sweep with stale pending field: %v", err)
	}
	if removedHeld != 1 {
		t.Errorf("heldstate.Sweep removed %d, want 1", removedHeld)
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
	if err := testenv.RelayCall(w.ctx, w.ing, testenv.RelayWorkflow, "Run", runID, "DeliveryExhausted",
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
