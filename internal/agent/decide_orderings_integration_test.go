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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/nats-io/nats.go/jetstream"
	restate "github.com/restatedev/sdk-go"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	v1connect "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1/agentruntimev1connect"
	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/apigw"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/appfake"
	"github.com/laenenai/agent-runtime/internal/approvalstate"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/authn/authtest"
	"github.com/laenenai/agent-runtime/internal/callerauth/callerauthtest"
	"github.com/laenenai/agent-runtime/internal/controls"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/runsignals"
	"github.com/laenenai/agent-runtime/internal/sandbox/session"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// toggleApprovalStore is the run's read side of the approval store. A test can
// make every read fail to exercise the delivery-failure backstop while the real
// record stays decided in the store.
type toggleApprovalStore struct {
	*approvalstate.Store
	fail  atomic.Bool
	reads atomic.Int32
}

func (s *toggleApprovalStore) Get(ctx context.Context, key string) (approvalstate.Record, error) {
	if s.fail.Load() {
		s.reads.Add(1)
		return approvalstate.Record{}, errors.New("approval store unavailable")
	}
	return s.Store.Get(ctx, key)
}

// orderingSender forwards the gateway's calls to Restate and can drop the
// one-way delivery, simulating a delivery that never reaches the run.
type orderingSender struct {
	ing          *restatex.Ingress
	dropDelivery atomic.Bool
	deliveries   atomic.Int32
}

func (s *orderingSender) Call(ctx context.Context, service, key, handler string, in, out any) error {
	return s.ing.Call(ctx, service, key, handler, in, out)
}

func (s *orderingSender) ResolveAwakeable(ctx context.Context, id string, payload any) error {
	return s.ing.ResolveAwakeable(ctx, id, payload)
}

// CallIdempotent forwards to Call; the key is not modelled.
func (s *orderingSender) CallIdempotent(ctx context.Context, service, key, handler, _ string, in, out any) error {
	return s.Call(ctx, service, key, handler, in, out)
}

func (s *orderingSender) SendIdempotent(ctx context.Context, service, key, handler, idem string, in any) error {
	s.deliveries.Add(1)
	if s.dropDelivery.Load() {
		return nil
	}
	return s.ing.SendIdempotent(ctx, service, key, handler, idem, in)
}

type orderingOpts struct {
	// script, when set, answers the model calls; else the run asks for
	// write_note once and then answers "done".
	script func(n int32) []string
	// controls wires an operator controls watcher (Controls) into the run.
	controls     bool
	waitSeconds  uint32
	holdSeconds  uint32
	caps         map[appauth.Capability]appauth.Endpoint
	dropDelivery bool
	failDelivery bool
}

type orderingHarness struct {
	watcher   *controls.Watcher
	runIssuer *authtest.Issuer
	ing       *restatex.Ingress
	js        jetstream.JetStream
	app       *appfake.App
	records   *runrecord.Store
	approvals *approvalstate.Store
	runReader *toggleApprovalStore
	resolver  *lateResolver
	sender    *orderingSender
	runs      v1connect.RunServiceClient
	tool      *approvalTool
	tk        tenancy.Key
	runID     string
	seq       int
}

func startOrderingHarness(t *testing.T, opts orderingOpts) *orderingHarness {
	t.Helper()

	script := opts.script
	if script == nil {
		script = func(n int32) []string {
			if n == 1 {
				return toolCall("write_note", `{"title":"test"}`)
			}
			return text("done")
		}
	}
	llmSrv := scriptedLiteLLM(t, script)
	nc, js := testenv.NATS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	records, err := runrecord.Open(ctx, js)
	if err != nil {
		t.Fatalf("runrecord.Open: %v", err)
	}
	approvals, err := approvalstate.Open(ctx, js)
	if err != nil {
		t.Fatalf("approvalstate.Open: %v", err)
	}
	reader := &toggleApprovalStore{Store: approvals}
	app := appfake.Start(t, appfake.Options{Iss: authtest.DefaultIssuer, DeploymentID: destructiveDeployment})
	issuersPath := filepath.Join(t.TempDir(), "issuers.yaml")
	issuersDoc := fmt.Sprintf("deployment_id: %q\nissuers:\n  - iss: %q\n    name: app\n    jwks_url: %q\n    dev: true\n",
		destructiveDeployment, authtest.DefaultIssuer, app.JWKSURL())
	if err := os.WriteFile(issuersPath, []byte(issuersDoc), 0o600); err != nil {
		t.Fatalf("write issuers: %v", err)
	}
	reg, err := appauth.LoadIssuers(issuersPath, false)
	if err != nil {
		t.Fatalf("load issuers: %v", err)
	}

	tool := &approvalTool{}
	keys := testenv.Keys(t)
	w := &agent.RunWorkflow{
		Issuers:      anyIssuer{},
		LLM:          llm.NewOpenAICompatible(llmSrv.URL, "test-key", nil),
		Model:        "test-model",
		Models:       []string{"test-model"},
		ModelClasses: map[string]string{"test-model": agent.ModelClassLocal},
		MaxSteps:     5,
		Registry:     tools.NewRegistry(tool),
		Pub:          events.NewPublisher(js),
		Audit:        js,
		JS:           js,
		Keys:         keys,
		Records:      records,
		Approvals:    reader,
	}
	var watcher *controls.Watcher
	if opts.controls {
		// The watcher outlives this setup's context: it serves the run.
		wctx, wcancel := context.WithCancel(context.Background())
		t.Cleanup(wcancel)
		watcher = controlsWatcher(wctx, t, js)
		w.Controls = watcher
	}
	if len(opts.caps) > 0 {
		w.Issuers = &scriptedIssuerSource{issuer: appauth.Issuer{
			Iss:          authtest.DefaultIssuer,
			DeploymentID: destructiveDeployment,
			Capabilities: opts.caps,
		}}
	}
	resolver := &lateResolver{}
	resolver.fail.Store(opts.failDelivery)
	ing := testenv.RestateEndpoint(t,
		restate.Reflect(w),
		restate.Reflect(&appSettingsThread{}),
		restate.Reflect(&agent.ThreadGate{Callers: callerauthtest.Verifier()}),
		restate.Reflect(&runsignals.Object{Approvals: approvals}),
		restate.Reflect(&runsignals.Gate{Callers: callerauthtest.Verifier()}),
		restate.Reflect(&agent.ApprovalDelivery{Approvals: approvals, Resolver: resolver}),
		restate.Reflect(&session.Object{NC: nc, JS: js, Keys: keys}),
		sandboxGate(),
	)
	resolver.ing.Store(&ing)

	sender := &orderingSender{ing: &ing}
	sender.dropDelivery.Store(opts.dropDelivery)
	// A run-token issuer, so a test can call the token-authenticated RPCs
	// (CancelRun) as the run's tenant.
	runIssuer, err := authtest.New()
	if err != nil {
		t.Fatalf("authtest.New: %v", err)
	}
	jwks, err := runIssuer.JWKS()
	if err != nil {
		t.Fatalf("run issuer JWKS: %v", err)
	}
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwks)
	}))
	t.Cleanup(jwksSrv.Close)
	srv := httptest.NewServer(apigw.New(apigw.Config{
		DevAuth:      true,
		JWKSURL:      jwksSrv.URL,
		Issuer:       authtest.DefaultIssuer,
		App:          reg,
		DeploymentID: destructiveDeployment,
		Replay:       authn.NewMemoryReplayCache(),
	}, js, sender))
	t.Cleanup(srv.Close)

	tk := tenancy.KeyFor(authtest.DefaultIssuer, "t1")
	settings := appLimitSettings("t1", "s1")
	settings.Iss = authtest.DefaultIssuer
	settings.Aud = destructiveDeployment
	settings.ApprovalWaitSeconds = opts.waitSeconds
	settings.ApprovalHoldSeconds = opts.holdSeconds
	internalID := appauth.InternalThreadID(authtest.DefaultIssuer, "s1")
	threadKey := agent.ThreadKey(tk, internalID)
	var put agent.PutResult
	if err := ing.Call(ctx, "Thread", threadKey, "PutSettings", settings, &put); err != nil {
		t.Fatalf("PutSettings: %v", err)
	}
	const runID = "run-decide"
	// The gateway copies the verified issuer's registry name onto the run.
	appName, err := telemetry.NewAppName("app")
	if err != nil {
		t.Fatalf("NewAppName: %v", err)
	}
	in := agent.RunInput{
		AppName:         appName,
		Tenant:          "t1",
		TenantKey:       tk,
		ThreadID:        internalID,
		RunID:           runID,
		Model:           "test-model",
		MessageIAT:      time.Now().Unix(),
		MJTI:            "mjti-1",
		StartLabel:      settings.Ceiling,
		StartedSettings: settings,
		Capabilities:    opts.caps,
	}
	if err := testenv.RelaySend(ctx, &ing, testenv.RelayWorkflow, "Run", runID, "Run", in); err != nil {
		t.Fatalf("start run: %v", err)
	}
	return &orderingHarness{
		watcher:   watcher,
		runIssuer: runIssuer,
		ing:       &ing,
		js:        js,
		app:       app,
		records:   records,
		approvals: approvals,
		runReader: reader,
		resolver:  resolver,
		sender:    sender,
		runs:      v1connect.NewRunServiceClient(srv.Client(), srv.URL),
		tool:      tool,
		tk:        tk,
		runID:     runID,
	}
}

func (h *orderingHarness) approvalKey(t *testing.T, approvalID string) string {
	t.Helper()
	key, err := approvalstate.Key(h.tk, h.runID, approvalID)
	if err != nil {
		t.Fatalf("approvalstate.Key: %v", err)
	}
	return key
}

// cancelRunRPC cancels the run through the gateway's CancelRun RPC with a run
// token of the run's tenant: a cancel that only resolves the run's cancel
// promise.
func (h *orderingHarness) cancelRunRPC(ctx context.Context, t *testing.T) error {
	t.Helper()
	raw, err := h.runIssuer.Mint(authn.RunClaims{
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
	req := connect.NewRequest(&v1.CancelRunRequest{RunId: h.runID})
	req.Header().Set("Authorization", "Bearer "+raw)
	_, err = h.runs.CancelRun(ctx, req)
	return err
}

func (h *orderingHarness) approve(ctx context.Context, t *testing.T, approvalID string, actionHash string) error {
	t.Helper()
	return h.decide(ctx, t, approvalID, actionHash, true)
}

// decide answers the approval through the gateway with a signed app command:
// approve when approved, else reject.
func (h *orderingHarness) decide(ctx context.Context, t *testing.T, approvalID string, actionHash string, approved bool) error {
	t.Helper()
	h.seq++
	now := time.Now()
	decision := "approve"
	if !approved {
		decision = "reject"
	}
	raw := h.app.SignApproval(map[string]any{
		"tenant": "t1", "thread": "s1", "mjti": "mjti-1",
		"run": h.runID, "approval": approvalID, "action_hash": actionHash,
		"approver": destructiveApprover, "decision": decision, "confirmation": "",
		"jti": fmt.Sprintf("cmd-order-%d-%d", now.UnixNano(), h.seq),
		"iat": now.Unix(), "exp": now.Unix() + 300,
	})
	_, err := h.runs.Approve(ctx, connect.NewRequest(&v1.ApproveRequest{
		RunId:       h.runID,
		ApprovalId:  approvalID,
		Approved:    approved,
		AppApproval: raw,
	}))
	return err
}

// TestDecideOrderings drives the R3-2 orderings between the run's timeout,
// the gateway's decision, cancel and delivery failure. Every row asserts the
// tool-call count, whether the run/approval is held, the Approve answer and the
// approval record state.
func TestDecideOrderings(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	restorePoll := agent.SetApprovalPollForTest(100*time.Millisecond, 400*time.Millisecond, 3)
	t.Cleanup(restorePoll)
	restoreDelivery := agent.SetApprovalDeliveryRetryForTest(1, 10*time.Millisecond, 10*time.Millisecond)
	t.Cleanup(restoreDelivery)

	holdCaps := map[appauth.Capability]appauth.Endpoint{
		appauth.CapSignals: {URL: "https://app.example/svc", Audience: "signals-aud"},
		appauth.CapLanding: {URL: "https://app.example/svc", Audience: "landing-aud"},
	}

	t.Run("timeout wins", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		h := startOrderingHarness(t, orderingOpts{waitSeconds: 1, holdSeconds: 600, caps: holdCaps})
		asked := waitApprovalRequest(ctx, t, h.js, h.runID)
		var out agent.RunOutput
		if err := waitWorkflowOutput(ctx, t, h.ing, h.runID, &out); err != nil {
			t.Fatalf("WorkflowOutput: %v", err)
		}
		if got := h.tool.calls.Load(); got != 0 {
			t.Errorf("tool calls = %d, want 0", got)
		}
		rec, err := h.approvals.Get(ctx, h.approvalKey(t, asked.ApprovalID))
		if err != nil {
			t.Fatalf("approvalstate.Get: %v", err)
		}
		if rec.State != approvalstate.StateHeld {
			t.Errorf("approval state = %q, want held", rec.State)
		}
		runRec, err := h.records.Get(ctx, h.tk, h.runID)
		if err != nil {
			t.Fatalf("runrecord.Get: %v", err)
		}
		if runRec.State != runrecord.StateHeld {
			t.Errorf("run state = %q, want held", runRec.State)
		}
		err = h.approve(ctx, t, asked.ApprovalID, asked.ActionHash)
		if code := connect.CodeOf(err); code != connect.CodeFailedPrecondition {
			t.Errorf("Approve after hold code = %v, want FailedPrecondition (err: %v)", code, err)
		}
		rec, err = h.approvals.Get(ctx, h.approvalKey(t, asked.ApprovalID))
		if err != nil || rec.State != approvalstate.StateHeld {
			t.Errorf("approval record after refused Approve = %+v (err %v), want held", rec, err)
		}
	})

	t.Run("gateway wins then timer", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		h := startOrderingHarness(t, orderingOpts{waitSeconds: 2, dropDelivery: true})
		asked := waitApprovalRequest(ctx, t, h.js, h.runID)
		if err := h.approve(ctx, t, asked.ApprovalID, asked.ActionHash); err != nil {
			t.Fatalf("Approve: %v", err)
		}
		var out agent.RunOutput
		if err := waitWorkflowOutput(ctx, t, h.ing, h.runID, &out); err != nil {
			t.Fatalf("WorkflowOutput: %v", err)
		}
		if got := h.tool.calls.Load(); got != 1 {
			t.Errorf("tool calls = %d, want 1", got)
		}
		rec, err := h.approvals.Get(ctx, h.approvalKey(t, asked.ApprovalID))
		if err != nil || rec.State != approvalstate.StateDecided {
			t.Errorf("approval record = %+v (err %v), want decided", rec, err)
		}
		runRec, err := h.records.Get(ctx, h.tk, h.runID)
		if err != nil {
			t.Fatalf("runrecord.Get: %v", err)
		}
		if runRec.State == runrecord.StateHeld {
			t.Errorf("run state = %q, want not held", runRec.State)
		}
	})

	t.Run("gateway wins delivery fails", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		h := startOrderingHarness(t, orderingOpts{waitSeconds: 600, dropDelivery: true})
		asked := waitApprovalRequest(ctx, t, h.js, h.runID)
		started := time.Now()
		if err := h.approve(ctx, t, asked.ApprovalID, asked.ActionHash); err != nil {
			t.Fatalf("Approve: %v", err)
		}
		var out agent.RunOutput
		if err := waitWorkflowOutput(ctx, t, h.ing, h.runID, &out); err != nil {
			t.Fatalf("WorkflowOutput: %v", err)
		}
		if elapsed := time.Since(started); elapsed > 20*time.Second {
			t.Errorf("run took %s after the failed delivery; the poll backstop did not wake it", elapsed)
		}
		if got := h.tool.calls.Load(); got != 1 {
			t.Errorf("tool calls = %d, want 1", got)
		}
		rec, err := h.approvals.Get(ctx, h.approvalKey(t, asked.ApprovalID))
		if err != nil || rec.State != approvalstate.StateDecided {
			t.Errorf("approval record = %+v (err %v), want decided", rec, err)
		}
		runRec, err := h.records.Get(ctx, h.tk, h.runID)
		if err != nil {
			t.Fatalf("runrecord.Get: %v", err)
		}
		if runRec.State == runrecord.StateHeld {
			t.Errorf("run state = %q, want not held", runRec.State)
		}
	})

	t.Run("decision undeliverable", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		collect, restoreMetrics := telemetry.InstallTestMetricReader()
		defer restoreMetrics()
		h := startOrderingHarness(t, orderingOpts{waitSeconds: 600, failDelivery: true})
		asked := waitApprovalRequest(ctx, t, h.js, h.runID)
		h.runReader.fail.Store(true)
		if err := h.approve(ctx, t, asked.ApprovalID, asked.ActionHash); err != nil {
			t.Fatalf("Approve: %v", err)
		}
		var out agent.RunOutput
		if err := waitWorkflowOutput(ctx, t, h.ing, h.runID, &out); err != nil {
			t.Fatalf("WorkflowOutput: %v", err)
		}
		if out.StopReason != "decision_delivery_failed" {
			t.Errorf("StopReason = %q, want decision_delivery_failed", out.StopReason)
		}
		const wantFailedReads = 3
		if got := h.runReader.reads.Load(); got != wantFailedReads {
			t.Errorf("failed approval reads = %d, want %d before stopping", got, wantFailedReads)
		}
		if got := h.tool.calls.Load(); got != 0 {
			t.Errorf("tool calls = %d, want 0", got)
		}
		rec, err := h.approvals.Get(ctx, h.approvalKey(t, asked.ApprovalID))
		if err != nil || rec.State != approvalstate.StateDecided {
			t.Errorf("approval record = %+v (err %v), want decided", rec, err)
		}
		if got := metricRefusalCount(collect(), "decision_delivery_failed"); got == 0 {
			t.Errorf("agentruntime.app.refusals{reason=\"decision_delivery_failed\"} = %d, want > 0", got)
		}
		// The refusal carries the run's registry name as its app label (TEL-1).
		for _, p := range collect() {
			if p.Name == "agentruntime.app.refusals" && p.Labels["reason"] == "decision_delivery_failed" && p.Labels["app"] != "app" {
				t.Errorf("decision_delivery_failed refusal app = %q, want the registry name app", p.Labels["app"])
			}
		}
	})

	t.Run("decision undeliverable cancels pending approval", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		collect, restoreMetrics := telemetry.InstallTestMetricReader()
		defer restoreMetrics()
		h := startOrderingHarness(t, orderingOpts{waitSeconds: 600})
		asked := waitApprovalRequest(ctx, t, h.js, h.runID)
		h.runReader.fail.Store(true)
		if err := testenv.RelayCall(ctx, h.ing, testenv.RelayWorkflow, "Run", h.runID, "DeliveryExhausted",
			agent.ApprovalDeliveryExhausted{ApprovalID: asked.ApprovalID}, nil); err != nil {
			t.Fatalf("DeliveryExhausted: %v", err)
		}
		var out agent.RunOutput
		if err := waitWorkflowOutput(ctx, t, h.ing, h.runID, &out); err != nil {
			t.Fatalf("WorkflowOutput: %v", err)
		}
		if out.StopReason != "decision_delivery_failed" {
			t.Errorf("StopReason = %q, want decision_delivery_failed", out.StopReason)
		}
		rec, err := h.approvals.Get(ctx, h.approvalKey(t, asked.ApprovalID))
		if err != nil || rec.State != approvalstate.StateCancelled {
			t.Errorf("approval record = %+v (err %v), want cancelled", rec, err)
		}
		err = h.approve(ctx, t, asked.ApprovalID, asked.ActionHash)
		if code := connect.CodeOf(err); code != connect.CodeFailedPrecondition {
			t.Errorf("Approve after undeliverable stop code = %v, want FailedPrecondition (err: %v)", code, err)
		}
		if got := h.tool.calls.Load(); got != 0 {
			t.Errorf("tool calls = %d, want 0", got)
		}
		if got := metricRefusalCount(collect(), "decision_delivery_failed"); got == 0 {
			t.Errorf("decision_delivery_failed count = %d, want > 0", got)
		}
	})

	t.Run("reads fail without exhausted delivery", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		collect, restoreMetrics := telemetry.InstallTestMetricReader()
		defer restoreMetrics()
		h := startOrderingHarness(t, orderingOpts{waitSeconds: 2})
		asked := waitApprovalRequest(ctx, t, h.js, h.runID)
		h.runReader.fail.Store(true)
		var out agent.RunOutput
		if err := waitWorkflowOutput(ctx, t, h.ing, h.runID, &out); err != nil {
			t.Fatalf("WorkflowOutput: %v", err)
		}
		if out.StopReason == "decision_delivery_failed" {
			t.Fatalf("StopReason = decision_delivery_failed after read failures alone; want the run to wait or time out normally")
		}
		if out.StopReason != "final" {
			t.Errorf("StopReason = %q, want final after the normal timeout", out.StopReason)
		}
		if got := h.tool.calls.Load(); got != 0 {
			t.Errorf("tool calls = %d, want 0", got)
		}
		if got := h.runReader.reads.Load(); got < 3 {
			t.Errorf("failed approval reads = %d, want at least 3 before the timeout", got)
		}
		rec, err := h.approvals.Get(ctx, h.approvalKey(t, asked.ApprovalID))
		if err != nil || rec.State != approvalstate.StateExpired {
			t.Errorf("approval record = %+v (err %v), want expired", rec, err)
		}
		if got := metricRefusalCount(collect(), "decision_delivery_failed"); got != 0 {
			t.Errorf("decision_delivery_failed count = %d, want 0 when delivery never exhausted", got)
		}
	})

	t.Run("cancel first", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		h := startOrderingHarness(t, orderingOpts{waitSeconds: 600})
		asked := waitApprovalRequest(ctx, t, h.js, h.runID)
		approvalKey := h.approvalKey(t, asked.ApprovalID)
		objKey, err := runsignals.ObjectKey(h.tk, h.runID)
		if err != nil {
			t.Fatalf("runsignals.ObjectKey: %v", err)
		}
		var cancelled runsignals.TransitionResult
		if err := runsignals.CallTransition(ctx, h.ing, objKey, runsignals.TransitionInput{
			ApprovalKey: approvalKey, From: approvalstate.StatePending,
			To: approvalstate.StateCancelled, Author: "cancel:test:1",
		}, &cancelled); err != nil || !cancelled.Won {
			t.Fatalf("cancel transition: won=%v err=%v", cancelled.Won, err)
		}
		waitRunState(ctx, t, h.records, h.tk, h.runID, runrecord.StateCancelled)
		if got := h.tool.calls.Load(); got != 0 {
			t.Errorf("tool calls = %d, want 0", got)
		}
		err = h.approve(ctx, t, asked.ApprovalID, asked.ActionHash)
		if code := connect.CodeOf(err); code != connect.CodeFailedPrecondition {
			t.Errorf("Approve after cancel code = %v, want FailedPrecondition (err: %v)", code, err)
		}
		rec, err := h.approvals.Get(ctx, approvalKey)
		if err != nil || rec.State != approvalstate.StateCancelled {
			t.Errorf("approval record = %+v (err %v), want cancelled", rec, err)
		}
	})

	t.Run("decide first", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		// The decision is recorded first; the stale cancel transition and
		// Run/Cancel follow, and both land after the run has read the decided
		// record but before it acts on it (§10a.4: the run stops at the next
		// step boundary, and the approved action is one). With delivery
		// dropped the run learns of the decision only from its poll; a gate
		// holds the run at that read until Run/Cancel has returned, so the
		// ordering is fixed by the gate, not by the poll interval.
		reached := make(chan struct{})
		release := make(chan struct{})
		var once sync.Once
		restoreGate := agent.SetAfterApprovalDecidedForTest(func(string) {
			once.Do(func() { close(reached) })
			select {
			case <-release:
			case <-time.After(20 * time.Second):
			}
		})
		defer restoreGate()
		h := startOrderingHarness(t, orderingOpts{waitSeconds: 600, dropDelivery: true})
		asked := waitApprovalRequest(ctx, t, h.js, h.runID)
		if err := h.approve(ctx, t, asked.ApprovalID, asked.ActionHash); err != nil {
			t.Fatalf("Approve: %v", err)
		}
		approvalKey := h.approvalKey(t, asked.ApprovalID)
		objKey, err := runsignals.ObjectKey(h.tk, h.runID)
		if err != nil {
			t.Fatalf("runsignals.ObjectKey: %v", err)
		}
		var cancelAttempt runsignals.TransitionResult
		if err := runsignals.CallTransition(ctx, h.ing, objKey, runsignals.TransitionInput{
			ApprovalKey: approvalKey, From: approvalstate.StatePending,
			To: approvalstate.StateCancelled, Author: "cancel:test:2",
		}, &cancelAttempt); err != nil {
			t.Fatalf("cancel attempt: %v", err)
		}
		if cancelAttempt.Won || cancelAttempt.Current.State != approvalstate.StateDecided {
			t.Errorf("cancel after decide won=%v state=%q, want stale against decided", cancelAttempt.Won, cancelAttempt.Current.State)
		}
		select {
		case <-reached:
		case <-ctx.Done():
			t.Fatal("the run never read the decided approval record")
		}
		if err := h.ing.Call(ctx, "Run", h.runID, "Cancel", nil, nil); err != nil {
			close(release)
			t.Fatalf("Run/Cancel: %v", err)
		}
		close(release)
		waitRunState(ctx, t, h.records, h.tk, h.runID, runrecord.StateCancelled)
		if got := h.tool.calls.Load(); got != 0 {
			t.Errorf("tool calls = %d, want 0", got)
		}
		rec, err := h.approvals.Get(ctx, approvalKey)
		if err != nil || rec.State != approvalstate.StateDecided {
			t.Errorf("approval record = %+v (err %v), want decided", rec, err)
		}
	})
}

// TestApprovalTimeoutLosesToCancelledPublishesCancelled proves the timeout
// path publishes the CAS WINNER's reason: when pending -> expired loses to a
// cancel that already moved the record to cancelled, approval.resolved says
// cancelled (never timeout) and the run ends cancelled.
func TestApprovalTimeoutLosesToCancelledPublishesCancelled(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	restorePoll := agent.SetApprovalPollForTest(30*time.Second, 30*time.Second, 3)
	t.Cleanup(restorePoll)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	var h *orderingHarness
	hookErrs := make(chan error, 1)
	var once sync.Once
	restoreHook := agent.SetBeforeApprovalTimeoutTransitionForTest(func(approvalID string) {
		once.Do(func() {
			approvalKey, err := approvalstate.Key(h.tk, h.runID, approvalID)
			if err != nil {
				hookErrs <- err
				return
			}
			objKey, err := runsignals.ObjectKey(h.tk, h.runID)
			if err != nil {
				hookErrs <- err
				return
			}
			cctx, ccancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer ccancel()
			var out runsignals.TransitionResult
			if err := runsignals.CallTransition(cctx, h.ing, objKey, runsignals.TransitionInput{
				ApprovalKey: approvalKey,
				From:        approvalstate.StatePending,
				To:          approvalstate.StateCancelled,
				Author:      "cancel:test:timeout",
			}, &out); err != nil {
				hookErrs <- err
				return
			}
			if !out.Won {
				hookErrs <- fmt.Errorf("cancel transition lost to %q, want won", out.Current.State)
				return
			}
			hookErrs <- nil
		})
	})
	t.Cleanup(restoreHook)

	h = startOrderingHarness(t, orderingOpts{waitSeconds: 2})
	asked := waitApprovalRequest(ctx, t, h.js, h.runID)
	waitRunState(ctx, t, h.records, h.tk, h.runID, runrecord.StateCancelled)
	select {
	case err := <-hookErrs:
		if err != nil {
			t.Fatalf("cancel hook: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the timeout hook never ran")
	}
	if got := h.tool.calls.Load(); got != 0 {
		t.Errorf("tool calls = %d, want 0", got)
	}
	rec, err := h.approvals.Get(ctx, h.approvalKey(t, asked.ApprovalID))
	if err != nil || rec.State != approvalstate.StateCancelled {
		t.Errorf("approval record = %+v (err %v), want cancelled", rec, err)
	}
	evs := replayEvents(ctx, t, h.js, h.runID)
	if !hasResolved(evs, asked.ApprovalID, false, "cancelled") {
		t.Errorf("events lack approval.resolved with the winner's reason cancelled")
	}
	if hasResolved(evs, asked.ApprovalID, false, "timeout") {
		t.Errorf("events published approval.resolved with reason timeout after the CAS lost to cancelled")
	}
}

// metricRefusalCount returns the sum of agentruntime.app.refusals points whose
// reason label matches want.
func metricRefusalCount(points []telemetry.TestMetricPoint, want string) int64 {
	var total int64
	for _, p := range points {
		if p.Name != "agentruntime.app.refusals" || p.Labels["reason"] != want {
			continue
		}
		total += p.Value
	}
	return total
}

// waitRunState waits until the durable run record reaches want.
func waitRunState(ctx context.Context, t *testing.T, records *runrecord.Store, tk tenancy.Key, runID, want string) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		rec, err := records.Get(ctx, tk, runID)
		if err == nil && rec.State == want {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("waiting for run state %s: %v", want, ctx.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
	t.Fatalf("run never reached state %s", want)
}

var _ = json.Marshal

// TestPromiseCancelAfterDecisionReadStopsTool covers the cancels that only
// resolve the run's cancel promise (no app cancel record): the gateway's
// CancelRun RPC and an operator's runs switch (StopInFlight -> Run/Cancel).
// Each lands after the run has read the decided (approved) record and before
// it acts on it; the approved action never runs and the run ends cancelled
// (§10a.4). A hook, not timing, places the cancel in the window.
func TestPromiseCancelAfterDecisionReadStopsTool(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	restorePoll := agent.SetApprovalPollForTest(100*time.Millisecond, 400*time.Millisecond, 3)
	t.Cleanup(restorePoll)

	cases := []struct {
		name   string
		cancel func(ctx context.Context, t *testing.T, h *orderingHarness) error
	}{
		{"CancelRun RPC", func(ctx context.Context, t *testing.T, h *orderingHarness) error {
			return h.cancelRunRPC(ctx, t)
		}},
		{"operator stop", func(ctx context.Context, t *testing.T, h *orderingHarness) error {
			// The operator's runs switch is set first, as cmd/runtime's
			// watcher sees it, then dispatched to the in-flight run.
			sw := putRunsSwitch(ctx, t, h)
			agent.StopInFlight(ctx, sw, h.ing)
			return nil
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			agent.ResetInflightForTest()
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			reached := make(chan struct{})
			release := make(chan struct{})
			var once sync.Once
			restoreGate := agent.SetAfterApprovalDecidedForTest(func(string) {
				once.Do(func() { close(reached) })
				select {
				case <-release:
				case <-time.After(20 * time.Second):
				}
			})
			defer restoreGate()
			// Delivery is dropped: the run reads the decision from its poll.
			h := startOrderingHarness(t, orderingOpts{waitSeconds: 600, dropDelivery: true, controls: true})
			asked := waitApprovalRequest(ctx, t, h.js, h.runID)
			if err := h.approve(ctx, t, asked.ApprovalID, asked.ActionHash); err != nil {
				t.Fatalf("Approve: %v", err)
			}
			select {
			case <-reached:
			case <-ctx.Done():
				t.Fatal("the run never read the decided approval record")
			}
			err := tc.cancel(ctx, t, h)
			close(release)
			if err != nil {
				t.Fatalf("cancel: %v", err)
			}
			waitRunState(ctx, t, h.records, h.tk, h.runID, runrecord.StateCancelled)
			if got := h.tool.calls.Load(); got != 0 {
				t.Errorf("tool calls = %d, want 0: the cancel was accepted before the approved action started", got)
			}
			rec, err := h.approvals.Get(ctx, h.approvalKey(t, asked.ApprovalID))
			if err != nil || rec.State != approvalstate.StateDecided {
				t.Errorf("approval record = %+v (err %v), want decided", rec, err)
			}
			if tc.name == "CancelRun RPC" {
				// The tenant's direct cancel is stopped_by_operator, outcome
				// cancelled (Change P-5).
				run, err := h.records.Get(ctx, h.tk, h.runID)
				if err != nil || run.State != runrecord.StateCancelled || run.StopReason != runsignals.ReasonStoppedByOperator {
					t.Errorf("run record = %q/%q (err %v), want cancelled/%s", run.State, run.StopReason, err, runsignals.ReasonStoppedByOperator)
				}
			}
			if tc.name == "operator stop" {
				// A kill switch is a policy stop, not a cancel (P-2).
				run, err := h.records.Get(ctx, h.tk, h.runID)
				if err != nil || run.StopReason != runsignals.ReasonPolicy {
					t.Errorf("run record stop reason = %q (err %v), want %q", run.StopReason, err, runsignals.ReasonPolicy)
				}
			}
		})
	}
}

// putRunsSwitch writes an operator's runs switch for the harness's tenant and
// waits until the run's controls watcher sees it. It returns the switch as the
// dispatcher passes it to StopInFlight.
func putRunsSwitch(ctx context.Context, t *testing.T, h *orderingHarness) controls.Switch {
	t.Helper()
	key, err := controls.Key(controls.KindRuns, "", h.tk)
	if err != nil {
		t.Fatalf("controls.Key: %v", err)
	}
	kv, err := h.js.KeyValue(ctx, natsx.KVControls)
	if err != nil {
		t.Fatalf("controls bucket: %v", err)
	}
	sw := controls.Switch{State: "stopped", Reason: "kill", By: "tester", At: time.Now().UTC()}
	value, err := json.Marshal(sw)
	if err != nil {
		t.Fatalf("encode switch: %v", err)
	}
	if _, err := kv.Put(ctx, key, value); err != nil {
		t.Fatalf("put switch: %v", err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := h.watcher.Snapshot().Stopped(controls.KindRuns, "", h.tk, time.Now().UTC()); ok {
			sw.Kind = controls.KindRuns
			sw.Tenant = h.tk.String()
			return sw
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("the watcher never saw the runs switch")
	return controls.Switch{}
}
