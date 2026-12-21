package apigw_test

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
	"github.com/laenenai/agent-runtime/internal/callerauth/callerauthtest"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/heldstate"
	"github.com/laenenai/agent-runtime/internal/keyring"
	"github.com/laenenai/agent-runtime/internal/labels"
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

// endThreadApprovalTool is a write tool that counts how often it ran.
type endThreadApprovalTool struct{ calls atomic.Int32 }

func (t *endThreadApprovalTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "write_note",
		Description: "Write a note.",
		Parameters:  json.RawMessage(`{"type":"object","properties":{"title":{"type":"string"}}}`),
	}
}

func (t *endThreadApprovalTool) Kind() tools.Kind { return tools.KindLocal }

func (t *endThreadApprovalTool) Approval() bool { return true }

func (t *endThreadApprovalTool) Invoke(context.Context, tools.Env, json.RawMessage) (tools.Result, error) {
	t.calls.Add(1)
	return tools.Result{Content: "note created"}, nil
}

// endThreadIssuerSource returns one fixed issuer entry for the run's registry
// check, with a bounded call count.
type endThreadIssuerSource struct {
	mu     sync.Mutex
	issuer appauth.Issuer
	calls  int
}

func (s *endThreadIssuerSource) Current(context.Context, string) (appauth.Issuer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	iss := s.issuer
	iss.Generation = uint64(s.calls) // #nosec G115 -- a bounded test counter.
	return iss, nil
}

// endThreadWorld is the whole app stack wired to a real Restate and NATS.
type endThreadWorld struct {
	t         *testing.T
	ctx       context.Context
	cancel    context.CancelFunc
	js        jetstream.JetStream
	ing       *restatex.Ingress
	app       *appfake.App
	reg       *appauth.Registry
	replay    authn.ReplayCache
	store     *appcontrols.Store
	records   *runrecord.Store
	approvals *approvalstate.Store
	keys      keyring.KeyManager
	model     *e2eLLM
	tool      *endThreadApprovalTool
	gw        e2eGateway
	tk        tenancy.Key
	issuerKey tenancy.IssuerKey
	at        string
	seq       int
}

func newEndThreadWorld(t *testing.T) *endThreadWorld {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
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
	keys := testenv.Keys(t)
	app := appfake.Start(t, appfake.Options{Iss: e2eIss, DeploymentID: e2eDeployment})
	reg := e2eRegistry(t, app, e2eDeployment)
	issuer, ok := reg.Lookup(e2eIss)
	if !ok {
		t.Fatal("the e2e registry lacks the test issuer")
	}
	model, llmSrv := newE2ELLM(t)
	tool := &endThreadApprovalTool{}

	workflow := &agent.RunWorkflow{
		LLM:          llm.NewOpenAICompatible(llmSrv.URL, "test-key", nil),
		Model:        e2eModel,
		Models:       []string{e2eModel},
		ModelClasses: map[string]string{e2eModel: agent.ModelClassLocal},
		MaxSteps:     10,
		Registry:     tools.NewRegistry(tool),
		Pub:          events.NewPublisher(js),
		Audit:        js,
		Records:      records,
		Approvals:    approvals,
		AppControls:  store,
		JS:           js,
		Keys:         keys,
		Issuers:      &endThreadIssuerSource{issuer: issuer},
	}
	ing := testenv.RestateEndpoint(t,
		restate.Reflect(workflow),
		restate.Reflect(&agent.ThreadObject{}),
		restate.Reflect(&agent.ThreadGate{Callers: callerauthtest.Verifier()}),
		restate.Reflect(&agent.ThreadIndexObject{}),
		restate.Reflect(&runsignals.Object{Approvals: approvals}),
		restate.Reflect(&runsignals.Gate{Callers: callerauthtest.Verifier()}),
		restate.Reflect(&agent.AppControl{Controls: store, Records: records, JS: js, Keys: keys, Callers: callerauthtest.Verifier()}),
		restate.Reflect(&session.Object{NC: nc, JS: js, Keys: keys}),
		sandboxGate(),
	)

	replay := authn.NewMemoryReplayCache()
	gw := startE2EGateway(t, apigw.Config{
		DevAuth:      true,
		App:          reg,
		DeploymentID: e2eDeployment,
		Replay:       replay,
		Keys:         keys,
	}, js, &ing)

	return &endThreadWorld{
		t:         t,
		ctx:       ctx,
		cancel:    cancel,
		js:        js,
		ing:       &ing,
		app:       app,
		reg:       reg,
		replay:    replay,
		store:     store,
		records:   records,
		approvals: approvals,
		keys:      keys,
		model:     model,
		tool:      tool,
		gw:        gw,
		tk:        tenancy.KeyFor(e2eIss, e2eTenant),
		issuerKey: tenancy.IssuerKeyFor(e2eIss),
		at:        appauth.InternalThreadID(e2eIss, e2eThread),
	}
}

func endThreadSettings(version uint64, waitSecs, holdSecs uint32) appauth.Settings {
	return appauth.Settings{
		Iss:     e2eIss,
		Aud:     e2eDeployment,
		Thread:  e2eThread,
		Tenant:  e2eTenant,
		Space:   e2eSpace,
		Owner:   e2eOwner,
		IAT:     time.Now().Unix(),
		Version: version,
		Ceiling: labels.Label{Level: "confidential"},
		Limits: appauth.Limits{
			ModelCalls:         5,
			Seconds:            60,
			MaxApprovalsPerRun: 2,
			MaxRunSeconds:      600,
		},
		ApprovalWaitSeconds: waitSecs,
		ApprovalHoldSeconds: holdSecs,
		ModelPolicy:         appauth.ModelPolicy{AllowedClasses: []string{"MODEL_CLASS_LOCAL"}},
	}
}

// createThread signs and creates the thread through the app gateway.
func (w *endThreadWorld) createThread(settings appauth.Settings) string {
	w.t.Helper()
	raw := w.app.SignSettings(settings)
	w.app.SetSettings(settings.Thread, raw)
	if _, err := w.gw.app.CreateThread(w.ctx, connect.NewRequest(&threadsv1.CreateThreadRequest{Settings: raw})); err != nil {
		w.t.Fatalf("CreateThread v%d: %v", settings.Version, err)
	}
	return raw
}

// updateSettings signs and stores a newer settings version through the gateway.
func (w *endThreadWorld) updateSettings(settings appauth.Settings) string {
	w.t.Helper()
	raw := w.app.SignSettings(settings)
	w.app.SetSettings(settings.Thread, raw)
	if _, err := w.gw.app.UpdateThreadSettings(w.ctx, connect.NewRequest(&threadsv1.UpdateThreadSettingsRequest{Settings: raw})); err != nil {
		w.t.Fatalf("UpdateThreadSettings v%d: %v", settings.Version, err)
	}
	return raw
}

func (w *endThreadWorld) messageToken(version uint64, mjti, content string) string {
	w.t.Helper()
	digest, err := appauth.MessagesDigest([]appauth.DigestMessage{{
		ID: "m1", Role: "user", Content: content,
	}})
	if err != nil {
		w.t.Fatalf("MessagesDigest: %v", err)
	}
	now := time.Now()
	return w.app.SignMessage(appauth.MessageToken{
		Iss:             e2eIss,
		Sub:             e2ePerson,
		Tenant:          e2eTenant,
		Thread:          e2eThread,
		SettingsVersion: version,
		Messages:        digest,
		JTI:             mjti,
		IAT:             now.Unix(),
		EXP:             now.Unix() + 900,
	})
}

// continuationToken signs a continuation's empty message list (README §2.4:
// a continuation carries no new message).
func (w *endThreadWorld) continuationToken(version uint64, mjti string) string {
	w.t.Helper()
	const emptyContinuation = "sha256:f4c58647ca26dc59ce0cd08d2f55ecf9d9cff4cce9b050e98b7f641d3a16b822"
	digest, err := appauth.MessagesDigest(nil)
	if err != nil {
		w.t.Fatalf("MessagesDigest(nil): %v", err)
	}
	if digest != emptyContinuation {
		w.t.Fatalf("empty continuation digest = %s, want %s", digest, emptyContinuation)
	}
	now := time.Now()
	return w.app.SignMessage(appauth.MessageToken{
		Iss:             e2eIss,
		Sub:             e2ePerson,
		Tenant:          e2eTenant,
		Thread:          e2eThread,
		SettingsVersion: version,
		Messages:        digest,
		JTI:             mjti,
		IAT:             now.Unix(),
		EXP:             now.Unix() + 900,
	})
}

// tombstoneRaw returns the stored tombstone bytes for the test thread.
func (w *endThreadWorld) tombstoneRaw() []byte {
	w.t.Helper()
	key, err := appcontrols.EndKey(w.issuerKey, w.at)
	if err != nil {
		w.t.Fatalf("appcontrols.EndKey: %v", err)
	}
	kv, err := w.js.KeyValue(w.ctx, appcontrols.BucketThreadEnds)
	if err != nil {
		w.t.Fatalf("KeyValue(%s): %v", appcontrols.BucketThreadEnds, err)
	}
	entry, err := kv.Get(w.ctx, key)
	if err != nil {
		w.t.Fatalf("Get(%q): %v", key, err)
	}
	return entry.Value()
}

// send starts one run through the given app gateway.
func (w *endThreadWorld) send(ctx context.Context, gw threadsv1connect.ThreadServiceClient, version uint64, mjti string) (string, error) {
	w.t.Helper()
	req := connect.NewRequest(&threadsv1.SendMessageRequest{
		ThreadId: e2eThread,
		Messages: []*v1.Message{{Id: "m1", Role: "user", Content: "hi"}},
	})
	req.Header().Set("Authorization", "Bearer "+w.messageToken(version, mjti, "hi"))
	res, err := gw.SendMessage(ctx, req)
	if err != nil {
		return "", err
	}
	return res.Msg.GetRunId(), nil
}

// signedControl signs one control command for the given fake app.
func (w *endThreadWorld) signedControl(on *appfake.App, tenant, action string, seq uint64, target map[string]any) string {
	w.t.Helper()
	w.seq++
	now := time.Now()
	doc := map[string]any{
		"tenant":           tenant,
		"action":           action,
		"reason":           "",
		"seq":              seq,
		"decided":          now.Unix(),
		"duration_seconds": 0,
		"jti":              fmt.Sprintf("end-ctl-%d-%d", now.UnixNano(), w.seq),
		"iat":              now.Unix(),
		"exp":              now.Unix() + 300,
		"target":           target,
	}
	if action == "stop" {
		doc["reason"] = "stopped"
	}
	return on.SignControl(doc)
}

func (w *endThreadWorld) applyControl(ctx context.Context, c v1connect.ControlServiceClient, raw string) (*v1.ApplyAppControlResponse, error) {
	w.t.Helper()
	res, err := c.ApplyAppControl(ctx, connect.NewRequest(&v1.ApplyAppControlRequest{Command: raw}))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

// applyEndThread sends one fresh end_thread command for the test thread.
func (w *endThreadWorld) applyEndThread(ctx context.Context, c v1connect.ControlServiceClient, seq uint64) (*v1.ApplyAppControlResponse, error) {
	w.t.Helper()
	return w.applyControl(ctx, c, w.signedControl(w.app, e2eTenant, "end_thread", seq, map[string]any{
		"kind": "thread", "id": e2eThread,
	}))
}

func (w *endThreadWorld) waitRunState(runID, want string) {
	w.t.Helper()
	deadline := time.Now().Add(45 * time.Second)
	for {
		rec, err := w.records.Get(w.ctx, w.tk, runID)
		if err == nil && rec.State == want {
			return
		}
		if time.Now().After(deadline) {
			w.t.Fatalf("run %s state = %q, err %v; want %s", runID, rec.State, err, want)
		}
		select {
		case <-w.ctx.Done():
			w.t.Fatalf("waiting for run %s state %s: %v", runID, want, w.ctx.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// waitApprovalRequest waits until runID publishes approval.requested and
// returns its approval id.
func (w *endThreadWorld) waitApprovalRequest(runID string) string {
	w.t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		rctx, cancel := context.WithTimeout(w.ctx, 2*time.Second)
		ch, err := events.Replay(rctx, w.js, runID, 0)
		if err == nil {
			for e := range ch {
				if e.Type != events.Custom {
					continue
				}
				var asked struct {
					Name       string `json:"name"`
					ApprovalID string `json:"approval_id"`
				}
				if json.Unmarshal(e.Payload, &asked) == nil && asked.Name == "approval.requested" {
					cancel()
					return asked.ApprovalID
				}
			}
		}
		cancel()
		select {
		case <-w.ctx.Done():
			w.t.Fatalf("waiting for approval.requested: %v", w.ctx.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
	w.t.Fatal("the run never published approval.requested")
	return ""
}

func (w *endThreadWorld) waitHeld(runID string) string {
	w.t.Helper()
	approvalID := w.waitApprovalRequest(runID)
	w.waitRunState(runID, runrecord.StateHeld)
	return approvalID
}

// waitPending waits until the run record is running with the named approval.
func (w *endThreadWorld) waitPending(runID, approvalID string) {
	w.t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		rec, err := w.records.Get(w.ctx, w.tk, runID)
		if err == nil && rec.State == runrecord.StateRunning && rec.PendingApproval == approvalID {
			return
		}
		if time.Now().After(deadline) {
			w.t.Fatalf("run %s record = %+v, err %v; want running with pending %s", runID, rec, err, approvalID)
		}
		select {
		case <-w.ctx.Done():
			w.t.Fatalf("waiting for run %s pending: %v", runID, w.ctx.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// waitRunOutput waits for the Run workflow's output.
func (w *endThreadWorld) waitRunOutput(runID string) agent.RunOutput {
	w.t.Helper()
	deadline := time.Now().Add(45 * time.Second)
	for {
		var out agent.RunOutput
		err := w.ing.WorkflowOutput(w.ctx, "Run", runID, &out)
		if err == nil {
			return out
		}
		var httpErr *restatex.HTTPError
		notReady := false
		if errors.As(err, &httpErr) {
			notReady = httpErr.Status == 470 ||
				(httpErr.Status == http.StatusNotFound && strings.Contains(httpErr.Debug(), "invocation not found"))
		}
		if !notReady || time.Now().After(deadline) {
			w.t.Fatalf("WorkflowOutput(%s): %v", runID, err)
		}
		select {
		case <-w.ctx.Done():
			w.t.Fatalf("waiting for run %s output: %v", runID, w.ctx.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func (w *endThreadWorld) approvalRecord(runID, approvalID string) approvalstate.Record {
	w.t.Helper()
	key, err := approvalstate.Key(w.tk, runID, approvalID)
	if err != nil {
		w.t.Fatalf("approvalstate.Key: %v", err)
	}
	rec, err := w.approvals.Get(w.ctx, key)
	if err != nil {
		w.t.Fatalf("approvals.Get: %v", err)
	}
	return rec
}

func (w *endThreadWorld) heldStore() *heldstate.Store {
	w.t.Helper()
	rk, err := runkeys.Open(w.ctx, w.js, w.keys, w.tk)
	if err != nil {
		w.t.Fatalf("runkeys.Open: %v", err)
	}
	hs, err := heldstate.Open(w.ctx, w.js, rk, w.tk)
	if err != nil {
		w.t.Fatalf("heldstate.Open: %v", err)
	}
	return hs
}

// TestEndThreadTombstoneRefuses proves END-2: after end_thread, CreateThread
// (including a replay of the stored document), UpdateThreadSettings and
// SendMessage answer failed_precondition thread_ended and no run starts.
func TestEndThreadTombstoneRefuses(t *testing.T) {
	if testing.Short() {
		t.Skip("end-to-end test needs Docker for Restate")
	}
	w := newEndThreadWorld(t)
	v1Settings := endThreadSettings(1, 10, 0)
	v1Raw := w.createThread(v1Settings)

	res, err := w.applyEndThread(w.ctx, w.gw.control, 1)
	if err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("end_thread = %v, %v; want applied", res, err)
	}

	// The replay of the exact stored settings document is refused.
	_, err = w.gw.app.CreateThread(w.ctx, connect.NewRequest(&threadsv1.CreateThreadRequest{Settings: v1Raw}))
	if connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "thread_ended") {
		t.Errorf("CreateThread replay code = %v, err = %v; want FailedPrecondition thread_ended", connect.CodeOf(err), err)
	}
	// A fresh CreateThread for the same thread id is refused too.
	fresh := w.app.SignSettings(v1Settings)
	_, err = w.gw.app.CreateThread(w.ctx, connect.NewRequest(&threadsv1.CreateThreadRequest{Settings: fresh}))
	if connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "thread_ended") {
		t.Errorf("CreateThread fresh code = %v, err = %v; want FailedPrecondition thread_ended", connect.CodeOf(err), err)
	}

	// UpdateThreadSettings is refused.
	v2Settings := endThreadSettings(2, 10, 0)
	v2Raw := w.app.SignSettings(v2Settings)
	_, err = w.gw.app.UpdateThreadSettings(w.ctx, connect.NewRequest(&threadsv1.UpdateThreadSettingsRequest{Settings: v2Raw}))
	if connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "thread_ended") {
		t.Errorf("UpdateThreadSettings code = %v, err = %v; want FailedPrecondition thread_ended", connect.CodeOf(err), err)
	}

	// SendMessage is refused before any run record or model call exists.
	const mjti = "mjti_ended_send"
	_, err = w.send(w.ctx, w.gw.app, 1, mjti)
	if connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "thread_ended") {
		t.Fatalf("SendMessage code = %v, err = %v; want FailedPrecondition thread_ended", connect.CodeOf(err), err)
	}
	if _, err := w.records.RunForMJTI(w.ctx, w.tk, w.at, mjti); !errors.Is(err, runrecord.ErrNotFound) {
		t.Errorf("RunForMJTI after refused SendMessage = %v, want ErrNotFound", err)
	}

	// A continuation on the ended thread is refused with the same code before
	// the continuation path is reached (Task 8).
	const continuationMJTI = "mjti_ended_continuation"
	contReq := connect.NewRequest(&threadsv1.SendMessageRequest{
		ThreadId: e2eThread,
		Continuation: &threadsv1.Continuation{
			PrevRunId:   "run_prev",
			AppApproval: "compact-app-approval-jws",
		},
	})
	contReq.Header().Set("Authorization", "Bearer "+w.continuationToken(1, continuationMJTI))
	_, err = w.gw.app.SendMessage(w.ctx, contReq)
	if connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "thread_ended") {
		t.Errorf("SendMessage continuation code = %v, err = %v; want FailedPrecondition thread_ended", connect.CodeOf(err), err)
	}
	if _, err := w.records.RunForMJTI(w.ctx, w.tk, w.at, continuationMJTI); !errors.Is(err, runrecord.ErrNotFound) {
		t.Errorf("RunForMJTI after refused continuation = %v, want ErrNotFound", err)
	}
	if got := w.model.count(); got != 0 {
		t.Errorf("model calls = %d, want 0", got)
	}
}

// TestEndThreadResigned proves END-5. README §10 says: "Any other command,
// including the same seq with a different jti, is not applied and is answered
// stale", and the conformance list says: "a re-signed copy of an applied
// command (same seq, new jti) is stale." A re-signed end_thread therefore
// answers stale and never changes the tombstone.
func TestEndThreadResigned(t *testing.T) {
	if testing.Short() {
		t.Skip("end-to-end test needs Docker for Restate")
	}
	w := newEndThreadWorld(t)
	w.createThread(endThreadSettings(1, 10, 0))

	first, err := w.applyEndThread(w.ctx, w.gw.control, 1)
	if err != nil || first.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("first end_thread = %v, %v; want applied", first, err)
	}
	before := append([]byte(nil), w.tombstoneRaw()...)
	second, err := w.applyEndThread(w.ctx, w.gw.control, 1)
	if err != nil {
		t.Fatalf("re-signed end_thread: %v", err)
	}
	if got := second.GetResult(); got != v1.ApplyAppControlResponse_RESULT_STALE {
		t.Fatalf("re-signed end_thread result = %v, want stale (README §10: same seq with a different jti is stale)", got)
	}
	if after := w.tombstoneRaw(); string(after) != string(before) {
		t.Errorf("tombstone changed on a re-signed end_thread: before %s, after %s", before, after)
	}
	ended, err := w.store.Ended(w.ctx, w.issuerKey, w.at)
	if err != nil || !ended {
		t.Errorf("Ended after re-signed end_thread = %v, %v; want true", ended, err)
	}
}

// TestEndThreadAlreadyEndedIdempotent proves a repeated end_thread on an
// already-ended thread (even with a newer seq) answers stale, leaves the
// tombstone byte-identical, and changes no run or approval state again.
func TestEndThreadAlreadyEndedIdempotent(t *testing.T) {
	if testing.Short() {
		t.Skip("end-to-end test needs Docker for Restate")
	}
	w := newEndThreadWorld(t)
	w.createThread(endThreadSettings(1, 1, 600))
	w.model.script(func(call int) []string {
		if call == 1 {
			return e2eToolCall("write_note")
		}
		return e2eText("done")
	})
	runID, err := w.send(w.ctx, w.gw.app, 1, "mjti_end_twice")
	if err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	approvalID := w.waitHeld(runID)
	if out := w.waitRunOutput(runID); out.StopReason != "awaiting_approval" {
		t.Fatalf("StopReason = %q, want awaiting_approval", out.StopReason)
	}

	first, err := w.applyEndThread(w.ctx, w.gw.control, 1)
	if err != nil || first.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("first end_thread = %v, %v; want applied", first, err)
	}
	before := append([]byte(nil), w.tombstoneRaw()...)
	approvalBefore := w.approvalRecord(runID, approvalID)
	runBefore, err := w.records.Get(w.ctx, w.tk, runID)
	if err != nil {
		t.Fatalf("records.Get before repeat: %v", err)
	}
	if approvalBefore.State != approvalstate.StateCancelled || runBefore.State != runrecord.StateCancelled {
		t.Fatalf("state after first end_thread = approval %q run %q, want both cancelled", approvalBefore.State, runBefore.State)
	}

	second, err := w.applyEndThread(w.ctx, w.gw.control, 2)
	if err != nil {
		t.Fatalf("second end_thread: %v", err)
	}
	if got := second.GetResult(); got != v1.ApplyAppControlResponse_RESULT_STALE {
		t.Fatalf("second end_thread result = %v, want stale (idempotent)", got)
	}
	if after := w.tombstoneRaw(); string(after) != string(before) {
		t.Errorf("tombstone changed on a repeated end_thread: before %s, after %s", before, after)
	}
	approvalAfter := w.approvalRecord(runID, approvalID)
	if approvalAfter.State != approvalBefore.State || approvalAfter.Author != approvalBefore.Author || approvalAfter.Version != approvalBefore.Version {
		t.Errorf("approval changed on a repeated end_thread: before %+v, after %+v", approvalBefore, approvalAfter)
	}
	runAfter, err := w.records.Get(w.ctx, w.tk, runID)
	if err != nil {
		t.Fatalf("records.Get after repeat: %v", err)
	}
	if runAfter.State != runBefore.State {
		t.Errorf("run state changed on a repeated end_thread: before %q, after %q", runBefore.State, runAfter.State)
	}
}

// TestEndThreadResumeNeverRevives proves END-3: a later resume, whatever its
// seq, never revives an ended thread or removes its tombstone.
func TestEndThreadResumeNeverRevives(t *testing.T) {
	if testing.Short() {
		t.Skip("end-to-end test needs Docker for Restate")
	}
	w := newEndThreadWorld(t)
	v1Settings := endThreadSettings(1, 10, 0)
	v1Raw := w.createThread(v1Settings)

	if res, err := w.applyEndThread(w.ctx, w.gw.control, 1); err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("end_thread = %v, %v; want applied", res, err)
	}
	before := append([]byte(nil), w.tombstoneRaw()...)
	for _, seq := range []uint64{2, 99} {
		raw := w.signedControl(w.app, e2eTenant, "resume", seq, map[string]any{
			"kind": "thread", "id": e2eThread,
		})
		res, err := w.applyControl(w.ctx, w.gw.control, raw)
		if err != nil {
			if connect.CodeOf(err) != connect.CodeFailedPrecondition {
				t.Fatalf("resume seq %d: %v", seq, err)
			}
		} else if res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED && res.GetResult() != v1.ApplyAppControlResponse_RESULT_STALE {
			t.Fatalf("resume seq %d result = %v, want applied or stale", seq, res.GetResult())
		}
	}
	if after := w.tombstoneRaw(); string(after) != string(before) {
		t.Fatalf("tombstone changed after resume: before %s, after %s", before, after)
	}
	ended, err := w.store.Ended(w.ctx, w.issuerKey, w.at)
	if err != nil || !ended {
		t.Fatalf("Ended after resume = %v, %v; want true", ended, err)
	}
	_, err = w.gw.app.CreateThread(w.ctx, connect.NewRequest(&threadsv1.CreateThreadRequest{Settings: v1Raw}))
	if connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "thread_ended") {
		t.Errorf("CreateThread replay after resume: code = %v, err = %v; want thread_ended", connect.CodeOf(err), err)
	}
	_, err = w.gw.app.UpdateThreadSettings(w.ctx, connect.NewRequest(&threadsv1.UpdateThreadSettingsRequest{
		Settings: w.app.SignSettings(endThreadSettings(2, 10, 0)),
	}))
	if connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "thread_ended") {
		t.Errorf("UpdateThreadSettings after resume: code = %v, err = %v; want thread_ended", connect.CodeOf(err), err)
	}
	_, err = w.send(w.ctx, w.gw.app, 1, "mjti_after_resume")
	if connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "thread_ended") {
		t.Errorf("SendMessage after resume: code = %v, err = %v; want thread_ended", connect.CodeOf(err), err)
	}
}

// TestEndThreadOtherTenant proves END-4: end_thread for another tenant's thread
// is refused like an absent thread and writes no tombstone.
func TestEndThreadOtherTenant(t *testing.T) {
	if testing.Short() {
		t.Skip("end-to-end test needs Docker for Restate")
	}
	w := newEndThreadWorld(t)
	w.model.script(func(int) []string { return e2eText("done") })
	w.createThread(endThreadSettings(1, 10, 0))

	// Same issuer, another tenant: the thread is absent under that tenant key.
	raw := w.signedControl(w.app, "t2", "end_thread", 1, map[string]any{
		"kind": "thread", "id": e2eThread,
	})
	if _, err := w.applyControl(w.ctx, w.gw.control, raw); connect.CodeOf(err) != connect.CodeNotFound {
		t.Errorf("other tenant end_thread code = %v, want NotFound (err: %v)", connect.CodeOf(err), err)
	}
	// Another issuer, same raw tenant: the derived thread id does not exist.
	const otherIss = "https://other-endthread.example"
	appB := appfake.Start(t, appfake.Options{Iss: otherIss, DeploymentID: e2eDeployment})
	path := filepath.Join(t.TempDir(), "issuers.yaml")
	doc := fmt.Sprintf("deployment_id: %q\nissuers:\n  - iss: %q\n    name: app\n    jwks_url: %q\n    dev: true\n  - iss: %q\n    name: other-app\n    jwks_url: %q\n    dev: true\n",
		e2eDeployment, e2eIss, w.app.JWKSURL(), otherIss, appB.JWKSURL())
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatalf("write issuers: %v", err)
	}
	reg2, err := appauth.LoadIssuers(path, false)
	if err != nil {
		t.Fatalf("LoadIssuers: %v", err)
	}
	gw2 := startE2EGateway(t, apigw.Config{
		DevAuth:      true,
		App:          reg2,
		DeploymentID: e2eDeployment,
		Replay:       authn.NewMemoryReplayCache(),
		Keys:         w.keys,
	}, w.js, w.ing)
	raw = w.signedControl(appB, e2eTenant, "end_thread", 1, map[string]any{
		"kind": "thread", "id": e2eThread,
	})
	if _, err := w.applyControl(w.ctx, gw2.control, raw); connect.CodeOf(err) != connect.CodeNotFound {
		t.Errorf("other issuer end_thread code = %v, want NotFound (err: %v)", connect.CodeOf(err), err)
	}
	if ended, err := w.store.Ended(w.ctx, w.issuerKey, w.at); err != nil || ended {
		t.Errorf("Ended after refused end_thread = %v, %v; want false", ended, err)
	}
	otherKey := tenancy.IssuerKeyFor(otherIss)
	otherAT := appauth.InternalThreadID(otherIss, e2eThread)
	if ended, err := w.store.Ended(w.ctx, otherKey, otherAT); err != nil || ended {
		t.Errorf("other issuer Ended = %v, %v; want false", ended, err)
	}

	// The thread still works after the refused end_thread.
	runID, err := w.send(w.ctx, w.gw.app, 1, "mjti_other_tenant_still_live")
	if err != nil {
		t.Fatalf("SendMessage after refused end_thread: %v", err)
	}
	if out := w.waitRunOutput(runID); out.StopReason != "final" {
		t.Errorf("StopReason = %q, want final", out.StopReason)
	}

	// Another app's thread with the same raw thread id, and another tenant's
	// own thread of the same app, exist before the original thread ends.
	settingsB := endThreadSettings(1, 10, 0)
	settingsB.Iss = otherIss
	rawB := appB.SignSettings(settingsB)
	appB.SetSettings(e2eThread, rawB)
	if _, err := gw2.app.CreateThread(w.ctx, connect.NewRequest(&threadsv1.CreateThreadRequest{Settings: rawB})); err != nil {
		t.Fatalf("CreateThread other issuer, same thread id: %v", err)
	}
	const otherTenantThread = "thr_01JFQ7Z8K3M9X2C4V6B8N0P1R9"
	settingsT2 := endThreadSettings(1, 10, 0)
	settingsT2.Tenant = "t2"
	settingsT2.Thread = otherTenantThread
	rawT2 := w.app.SignSettings(settingsT2)
	w.app.SetSettings(otherTenantThread, rawT2)
	if _, err := w.gw.app.CreateThread(w.ctx, connect.NewRequest(&threadsv1.CreateThreadRequest{Settings: rawT2})); err != nil {
		t.Fatalf("CreateThread other tenant: %v", err)
	}

	// End the original thread.
	if res, err := w.applyEndThread(w.ctx, w.gw.control, 1); err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("end_thread original = %v, %v; want applied", res, err)
	}
	if ended, err := w.store.Ended(w.ctx, w.issuerKey, w.at); err != nil || !ended {
		t.Fatalf("original Ended = %v, %v; want true", ended, err)
	}
	// The other app with the same raw thread id is unaffected: its derived
	// thread and issuer key are its own.
	if ended, err := w.store.Ended(w.ctx, otherKey, otherAT); err != nil || ended {
		t.Errorf("other app Ended after original end_thread = %v, %v; want false", ended, err)
	}
	settingsB2 := endThreadSettings(2, 10, 0)
	settingsB2.Iss = otherIss
	rawB2 := appB.SignSettings(settingsB2)
	appB.SetSettings(e2eThread, rawB2)
	if _, err := gw2.app.UpdateThreadSettings(w.ctx, connect.NewRequest(&threadsv1.UpdateThreadSettingsRequest{Settings: rawB2})); err != nil {
		t.Errorf("UpdateThreadSettings for other app with the same thread id: %v", err)
	}
	// Another tenant of the same app is unaffected for its own thread.
	settingsT2v2 := settingsT2
	settingsT2v2.Version = 2
	rawT2v2 := w.app.SignSettings(settingsT2v2)
	w.app.SetSettings(otherTenantThread, rawT2v2)
	if _, err := w.gw.app.UpdateThreadSettings(w.ctx, connect.NewRequest(&threadsv1.UpdateThreadSettingsRequest{Settings: rawT2v2})); err != nil {
		t.Errorf("UpdateThreadSettings for another tenant's thread: %v", err)
	}
}

// TestEndThreadDiscardsHeldState proves end_thread removes a held run's sealed
// state with the owner-free Discard: nothing is left in the held object store
// or its claim bucket, and a continuation can never claim it.
func TestEndThreadDiscardsHeldState(t *testing.T) {
	if testing.Short() {
		t.Skip("end-to-end test needs Docker for Restate")
	}
	w := newEndThreadWorld(t)
	w.createThread(endThreadSettings(1, 1, 600))
	w.model.script(func(call int) []string {
		if call == 1 {
			return e2eToolCall("write_note")
		}
		return e2eText("done")
	})
	const mjti = "mjti_end_held_discard"
	runID, err := w.send(w.ctx, w.gw.app, 1, mjti)
	if err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	approvalID := w.waitHeld(runID)
	if out := w.waitRunOutput(runID); out.StopReason != "awaiting_approval" {
		t.Fatalf("StopReason = %q, want awaiting_approval", out.StopReason)
	}
	hs := w.heldStore()
	if _, err := hs.Peek(w.ctx, w.at, runID, time.Now()); err != nil {
		t.Fatalf("held state before end_thread: %v", err)
	}

	res, err := w.applyEndThread(w.ctx, w.gw.control, 1)
	if err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("end_thread = %v, %v; want applied", res, err)
	}
	if rec := w.approvalRecord(runID, approvalID); rec.State != approvalstate.StateCancelled {
		t.Errorf("approval state = %q, want cancelled", rec.State)
	}
	if rec, _ := w.records.Get(w.ctx, w.tk, runID); rec.State != runrecord.StateCancelled {
		t.Errorf("run record state = %q, want cancelled", rec.State)
	}
	if _, err := hs.Peek(w.ctx, w.at, runID, time.Now()); !errors.Is(err, heldstate.ErrExpired) {
		t.Errorf("held state Peek after end_thread = %v, want ErrExpired", err)
	}
	objects, err := w.js.ObjectStore(w.ctx, "held-"+w.tk.String())
	if err != nil {
		t.Fatalf("ObjectStore: %v", err)
	}
	if _, err := objects.GetInfo(w.ctx, w.at+"/"+runID); err == nil {
		t.Errorf("held object still present after end_thread")
	}
	claims, err := w.js.KeyValue(w.ctx, "heldclaim-"+w.tk.String())
	if err != nil {
		t.Fatalf("KeyValue(heldclaim): %v", err)
	}
	if entry, err := claims.Get(w.ctx, w.at+"."+runID); err == nil {
		t.Errorf("held claim marker still present after end_thread: %s", entry.Value())
	}
	if _, err := hs.Claim(w.ctx, w.at, runID, "endthread_continuation", time.Now()); !errors.Is(err, heldstate.ErrExpired) {
		t.Errorf("held state Claim after end_thread = %v, want ErrExpired", err)
	}
	if got := w.tool.calls.Load(); got != 0 {
		t.Errorf("write_note ran %d times, want 0", got)
	}
}

// TestEndThreadCancelsRunningAndHeld proves END-1: end_thread cancels a running
// run waiting on an approval and a held run of the same thread, cancelling both
// approvals and discarding the held state.
func TestEndThreadCancelsRunningAndHeld(t *testing.T) {
	if testing.Short() {
		t.Skip("end-to-end test needs Docker for Restate")
	}
	w := newEndThreadWorld(t)
	collectMetrics, restoreMetrics := telemetry.InstallTestMetricReader()
	t.Cleanup(restoreMetrics)
	w.createThread(endThreadSettings(1, 1, 600))

	// First run: times out into a held run.
	w.model.script(func(call int) []string {
		if call == 1 {
			return e2eToolCall("write_note")
		}
		return e2eText("done")
	})
	heldRun, err := w.send(w.ctx, w.gw.app, 1, "mjti_end_held")
	if err != nil {
		t.Fatalf("held SendMessage: %v", err)
	}
	heldApproval := w.waitHeld(heldRun)
	if out := w.waitRunOutput(heldRun); out.StopReason != "awaiting_approval" {
		t.Fatalf("held StopReason = %q, want awaiting_approval", out.StopReason)
	}

	// Second run: waits on an approval with a long wait, so it is running.
	w.updateSettings(endThreadSettings(2, 600, 600))
	w.model.script(func(call int) []string {
		if call == 1 {
			return e2eToolCall("write_note")
		}
		return e2eText("done")
	})
	runningRun, err := w.send(w.ctx, w.gw.app, 2, "mjti_end_running")
	if err != nil {
		t.Fatalf("running SendMessage: %v", err)
	}
	runningApproval := w.waitApprovalRequest(runningRun)
	w.waitPending(runningRun, runningApproval)

	res, err := w.applyEndThread(w.ctx, w.gw.control, 1)
	if err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("end_thread = %v, %v; want applied", res, err)
	}
	if ended, err := w.store.Ended(w.ctx, w.issuerKey, w.at); err != nil || !ended {
		t.Fatalf("Ended after end_thread = %v, %v; want true", ended, err)
	}
	// The handler cancels both approvals synchronously before answering, so a
	// missing approval cancel fails here without waiting out the run timeout.
	for _, tc := range []struct {
		name, run, approval string
	}{
		{"held", heldRun, heldApproval},
		{"running", runningRun, runningApproval},
	} {
		if rec := w.approvalRecord(tc.run, tc.approval); rec.State != approvalstate.StateCancelled {
			t.Fatalf("%s approval state = %q, want cancelled", tc.name, rec.State)
		}
	}
	if _, err := w.heldStore().Peek(w.ctx, w.at, heldRun, time.Now()); !errors.Is(err, heldstate.ErrExpired) {
		t.Errorf("held state Peek after end_thread = %v, want ErrExpired", err)
	}
	w.waitRunState(runningRun, runrecord.StateCancelled)
	w.waitRunState(heldRun, runrecord.StateCancelled)
	if got := w.tool.calls.Load(); got != 0 {
		t.Errorf("write_note ran %d times, want 0", got)
	}

	// The cancelled run's metrics carry the app label: the issuer's registry
	// name, never an issuer URL or id (TEL-1).
	deadline := time.Now().Add(15 * time.Second)
	var cancelledRuns, cancelledDuration int64
	for {
		for _, p := range collectMetrics() {
			if p.Name != "agentruntime.runs" && p.Name != "agentruntime.run.duration" {
				continue
			}
			if p.Labels["outcome"] != string(telemetry.OutcomeCancelled) {
				continue
			}
			if p.Labels["app"] != "app" || len(p.Labels) != 2 {
				t.Errorf("%s cancelled labels = %v, want only app=app and outcome=cancelled", p.Name, p.Labels)
			}
			if p.Name == "agentruntime.runs" {
				cancelledRuns += p.Value
			} else {
				cancelledDuration += p.Value
			}
		}
		if cancelledRuns >= 1 && cancelledDuration >= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("cancelled run metrics = runs %d, duration %d; want both >= 1 with app=app", cancelledRuns, cancelledDuration)
		}
		time.Sleep(50 * time.Millisecond)
	}

	t.Run("signal_order_pending_task_11", func(t *testing.T) {
		t.Skip("pending Task 11: approval_resolved{cancelled} then run_stopped{thread_ended} (SIG-24)")
	})
}

// endThreadRaceSender forwards to Restate and can run a hook just before
// Thread/Send, after the gateway has accepted a message and written its mjti
// index but before the workflow is scheduled.
type endThreadRaceSender struct {
	ing              *restatex.Ingress
	beforeThreadSend func(context.Context) error
	fired            atomic.Bool
}

func (s *endThreadRaceSender) Call(ctx context.Context, service, key, handler string, in, out any) error {
	if service == agent.ThreadGateServiceName && handler == "Send" && s.beforeThreadSend != nil {
		if s.fired.CompareAndSwap(false, true) {
			if err := s.beforeThreadSend(ctx); err != nil {
				return err
			}
		}
	}
	return s.ing.Call(ctx, service, key, handler, in, out)
}

func (s *endThreadRaceSender) ResolveAwakeable(ctx context.Context, id string, payload any) error {
	return s.ing.ResolveAwakeable(ctx, id, payload)
}

func (s *endThreadRaceSender) SendIdempotent(ctx context.Context, service, key, handler, idempotencyKey string, in any) error {
	return s.ing.SendIdempotent(ctx, service, key, handler, idempotencyKey, in)
}

func startEndThreadGatewayWithSender(t *testing.T, w *endThreadWorld, sender apigw.ThreadSender) e2eGateway {
	t.Helper()
	srv := httptest.NewServer(apigw.New(apigw.Config{
		DevAuth:      true,
		App:          w.reg,
		DeploymentID: e2eDeployment,
		Replay:       w.replay,
		Keys:         w.keys,
	}, w.js, sender))
	t.Cleanup(srv.Close)
	hc := srv.Client()
	return e2eGateway{
		app:     threadsv1connect.NewThreadServiceClient(hc, srv.URL),
		threads: v1connect.NewThreadServiceClient(hc, srv.URL),
		runs:    v1connect.NewRunServiceClient(hc, srv.URL),
		control: v1connect.NewControlServiceClient(hc, srv.URL),
	}
}

// TestEndThreadRaceWithSendMessage proves a message accepted just before
// end_thread never reaches its model: the run-start tombstone check stops it
// after the gateway's own check and index write have already passed.
func TestEndThreadRaceWithSendMessage(t *testing.T) {
	if testing.Short() {
		t.Skip("end-to-end test needs Docker for Restate")
	}
	w := newEndThreadWorld(t)
	w.createThread(endThreadSettings(1, 10, 0))
	w.model.script(func(int) []string { return e2eText("done") })

	race := &endThreadRaceSender{ing: w.ing}
	raceGW := startEndThreadGatewayWithSender(t, w, race)
	var hookMu sync.Mutex
	var hookErr error
	race.beforeThreadSend = func(ctx context.Context) error {
		res, err := w.applyEndThread(ctx, raceGW.control, 1)
		hookMu.Lock()
		defer hookMu.Unlock()
		if err != nil {
			hookErr = err
			return err
		}
		if res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
			hookErr = fmt.Errorf("end_thread result = %v, want applied", res.GetResult())
			return hookErr
		}
		return nil
	}

	runID, err := w.send(w.ctx, raceGW.app, 1, "mjti_race_end_thread")
	if err != nil {
		t.Fatalf("SendMessage accepted just before end_thread: %v", err)
	}
	hookMu.Lock()
	err = hookErr
	hookMu.Unlock()
	if err != nil {
		t.Fatalf("end_thread in race: %v", err)
	}
	if !race.fired.Load() {
		t.Fatal("the race hook never fired")
	}
	w.waitRunState(runID, runrecord.StateCancelled)
	if got := w.model.count(); got != 0 {
		t.Errorf("model calls = %d, want 0: the run-start tombstone check stops the run", got)
	}
}
