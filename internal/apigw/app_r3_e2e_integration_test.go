package apigw_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/nats-io/nats.go/jetstream"
	restate "github.com/restatedev/sdk-go"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	agentsv1 "github.com/laenenai/agent-runtime/gen/go/app/agents/v1"
	threadsv1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/threads/v1"
	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/apigw"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/appcontrols"
	"github.com/laenenai/agent-runtime/internal/appfake"
	"github.com/laenenai/agent-runtime/internal/approvalstate"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/callerauth"
	"github.com/laenenai/agent-runtime/internal/callerauth/callerauthtest"
	"github.com/laenenai/agent-runtime/internal/controls"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/labels"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/runsignals"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
	"github.com/laenenai/agent-runtime/internal/toolauth"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// The R3 scenario's canaries (review finding 15). Every one is planted in the
// scenario; none may appear in a span, log line or metric label.
const (
	r3CanaryTenant     = "org_CANARYTENANT_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
	r3CanaryThreadMark = "CANARYTHREAD"
	r3CanarySub        = "idn_CANARYSUB_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
	r3CanaryApprover   = "idn_CANARYAPPROVER_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
	r3CanaryReason     = "CANARY-STOP-REASON stop now"
	r3CanaryHeldArg    = "CANARY-HELD-ARG"
	r3CanaryArg        = "CANARY-APPROVED-ARG"
	r3CanaryTracestate = "canary=CANARYTRACESTATE"
	r3Traceparent      = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
)

// r3Canaries are the strings the canary check looks for.
func r3Canaries() []string {
	return []string{
		"CANARYTENANT", r3CanaryThreadMark, "CANARYSUB", "CANARYAPPROVER",
		"CANARY-STOP-REASON", r3CanaryHeldArg, r3CanaryArg, "CANARYTRACESTATE",
	}
}

// r3Thread is one app thread id of the scenario; each carries the thread canary.
func r3Thread(letter string) string {
	return "thr_" + r3CanaryThreadMark + letter + "_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
}

// r3WriteTool is the approval-needing write tool. It records the arguments of
// each call and the model calls made before it.
type r3WriteTool struct {
	model *e2eLLM
	mu    sync.Mutex
	args  []string
	seen  []int
}

func (*r3WriteTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "write_note",
		Description: "Write a note.",
		Parameters:  json.RawMessage(`{"type":"object","properties":{"title":{"type":"string"}}}`),
	}
}

func (*r3WriteTool) Kind() tools.Kind { return tools.KindLocal }

func (*r3WriteTool) Approval() bool { return true }

func (w *r3WriteTool) Invoke(_ context.Context, _ tools.Env, args json.RawMessage) (tools.Result, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.args = append(w.args, string(args))
	w.seen = append(w.seen, w.model.count())
	return tools.Result{Content: "note created"}, nil
}

// reset forgets earlier calls and returns nothing.
func (w *r3WriteTool) reset() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.args, w.seen = nil, nil
}

func (w *r3WriteTool) calls() ([]string, []int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]string(nil), w.args...), append([]int(nil), w.seen...)
}

// r3WaitTool blocks until the test releases it (or the invocation ends), so a
// run is RUNNING when a stop arrives.
type r3WaitTool struct {
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (*r3WaitTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "wait_here",
		Description: "Wait.",
		Parameters:  json.RawMessage(`{"type":"object","properties":{}}`),
	}
}

func (*r3WaitTool) Kind() tools.Kind { return tools.KindLocal }

func (*r3WaitTool) Approval() bool { return false }

func (w *r3WaitTool) Invoke(ctx context.Context, _ tools.Env, _ json.RawMessage) (tools.Result, error) {
	select {
	case w.started <- struct{}{}:
	default:
	}
	select {
	case <-w.release:
	case <-ctx.Done():
		return tools.Result{}, ctx.Err()
	}
	return tools.Result{Content: "waited"}, nil
}

func (w *r3WaitTool) open() { w.once.Do(func() { close(w.release) }) }

// tracestateRecorder is the outbound transport of every Restate ingress client
// in the scenario. It records each tracestate header it would send.
type tracestateRecorder struct {
	mu   sync.Mutex
	seen []string
}

func (r *tracestateRecorder) RoundTrip(req *http.Request) (*http.Response, error) {
	if ts := req.Header.Get("tracestate"); ts != "" {
		r.mu.Lock()
		r.seen = append(r.seen, ts)
		r.mu.Unlock()
	}
	return http.DefaultTransport.RoundTrip(req)
}

func (r *tracestateRecorder) values() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.seen...)
}

// r3World is the whole R3 deployment wired as cmd/runtime and cmd/apigw wire
// it: the fake app with signals and landing, NATS, Restate with Run, Thread,
// ThreadIndex, RunSignals, RunSignalDelivery, RunSignalAudit, ApprovalDelivery
// and AppControl, the hold sweeper, the in-flight stopper, and two gateways.
type r3World struct {
	ctx      context.Context
	app      *appfake.App
	llm      *e2eLLM
	js       jetstream.JetStream
	ing      *restatex.Ingress
	records  *runrecord.Store
	outbound *tracestateRecorder
	write    *r3WriteTool
	wait     *r3WaitTool
	gwA, gwB e2eGateway
	// gwJS is the gateways' JetStream: the runtime's js unless the world runs
	// on the dev nats.conf, where each side connects as its own user.
	gwJS jetstream.JetStream
	tk   tenancy.Key
	// cfg is the gateways' configuration, for a test that starts its own.
	cfg   apigw.Config
	mjtis atomic.Int64
}

func startR3World(t *testing.T) *r3World {
	t.Helper()
	return startR3WorldWith(t, r3WorldOptions{})
}

// r3WorldOptions varies the R3 world.
type r3WorldOptions struct {
	// devNATS runs NATS from the real deploy/dev/nats/nats.conf: the runtime's
	// side (its stores, controls watcher and Restate handlers) connects as the
	// runtime user and the gateways as the apigw user, so a permission the dev
	// stack lacks fails here as it would there.
	devNATS bool
}

func startR3WorldWith(t *testing.T, opts r3WorldOptions) *r3World {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	t.Cleanup(cancel)
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate runtime key: %v", err)
	}
	signer := toolauth.NewSigner(priv, "runtime-r3-e2e")
	runtimeJWKS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(signer.JWKS())
	}))
	t.Cleanup(runtimeJWKS.Close)
	app := appfake.Start(t, appfake.Options{Iss: e2eIss, DeploymentID: e2eDeployment, RuntimeJWKSURL: runtimeJWKS.URL})
	registry := e2eRegistry(t, app, e2eDeployment)

	var js, gwJS jetstream.JetStream
	if opts.devNATS {
		dev := testenv.NATSDevConfig(t)
		_, js = dev.Core(t)
		gwJS, err = jetstream.New(dev.Connect(t, "apigw"))
		if err != nil {
			t.Fatalf("apigw jetstream: %v", err)
		}
	} else {
		_, js = testenv.NATS(t)
		gwJS = js
	}
	keys := testenv.Keys(t)
	replay, err := authn.NewNATSReplayCache(ctx, gwJS, 1)
	if err != nil {
		t.Fatalf("NewNATSReplayCache: %v", err)
	}
	records, err := runrecord.Open(ctx, js)
	if err != nil {
		t.Fatalf("runrecord.Open: %v", err)
	}
	approvals, err := approvalstate.Open(ctx, js)
	if err != nil {
		t.Fatalf("approvalstate.Open: %v", err)
	}
	appControls, err := appcontrols.Open(ctx, js)
	if err != nil {
		t.Fatalf("appcontrols.Open: %v", err)
	}
	watcher, err := controls.NewWatcher(ctx, js)
	if err != nil {
		t.Fatalf("controls.NewWatcher: %v", err)
	}
	select {
	case <-watcher.Ready():
	case <-ctx.Done():
		t.Fatal("controls watcher never became ready")
	}

	model, llmSrv := newE2ELLM(t)
	write := &r3WriteTool{model: model}
	wait := &r3WaitTool{started: make(chan struct{}, 1), release: make(chan struct{})}
	t.Cleanup(wait.open)
	outbound := &tracestateRecorder{}
	// The gateways and the runtime's goroutines share this ingress; it signs
	// as apigw, which the test registry lists for RunSignals/Transition
	// (production gives the runtime its own runtime-internal key).
	ing := &restatex.Ingress{HC: &http.Client{Transport: outbound}, Caller: callerauthtest.Signer(callerauth.RoleAPIGW)}

	run := &agent.RunWorkflow{
		LLM:          llm.NewOpenAICompatible(llmSrv.URL, "test-key", nil),
		Model:        e2eModel,
		Models:       []string{e2eModel},
		ModelClasses: map[string]string{e2eModel: agent.ModelClassLocal},
		MaxSteps:     10,
		Registry:     tools.NewRegistry(write, wait),
		Controls:     watcher,
		AppControls:  appControls,
		Ingress:      ing,
		Pub:          events.NewPublisher(js),
		Audit:        js,
		JS:           js,
		Keys:         keys,
		Issuers:      registry,
		Records:      records,
		Approvals:    approvals,
	}
	sealer := &runsignals.Sealer{JS: js, Keys: keys}
	endpoint := testenv.RestateEndpoint(t,
		restate.Reflect(run),
		restate.Reflect(&agent.ThreadObject{}),
		restate.Reflect(&agent.ThreadGate{Callers: callerauthtest.Verifier()}),
		restate.Reflect(&agent.ThreadIndexObject{}),
		restate.Reflect(&runsignals.Object{Approvals: approvals, Sealer: sealer, Audit: true}),
		restate.Reflect(&runsignals.Gate{Callers: callerauthtest.Verifier()}),
		restate.Reflect(&runsignals.Delivery{
			Records:      records,
			Issuers:      registry,
			Signer:       signer,
			DeploymentID: e2eDeployment,
			Sealer:       sealer,
		}),
		restate.Reflect(&runsignals.AuditService{JS: js}),
		restate.Reflect(&agent.ApprovalDelivery{Approvals: approvals, Resolver: ing}),
		runGate(),
		approvalGate(),
		agent.AppControlDefinition(&agent.AppControl{
			Controls:  appControls,
			Records:   records,
			Approvals: approvals,
			JS:        js,
			Keys:      keys,
			Callers:   callerauthtest.Verifier(),
		}),
	)
	ing.BaseURL = endpoint.BaseURL

	bgCtx, stopBackground := context.WithCancel(ctx)
	t.Cleanup(stopBackground)
	go agent.WatchIssuerCapabilityRemovals(bgCtx, registry, run)
	go agent.SweepHeldExpiries(bgCtx, run, 2*time.Second)
	switches, stopSwitches := watcher.Subscribe()
	t.Cleanup(stopSwitches)
	go func() {
		for {
			select {
			case <-bgCtx.Done():
				return
			case sw, ok := <-switches:
				if !ok {
					return
				}
				agent.StopInFlight(bgCtx, sw, ing)
			}
		}
	}()

	cfg := apigw.Config{
		App:          registry,
		DeploymentID: e2eDeployment,
		AppSigner:    signer,
		Replay:       replay,
		Keys:         keys,
	}
	return &r3World{
		ctx:      ctx,
		app:      app,
		llm:      model,
		js:       js,
		ing:      ing,
		records:  records,
		outbound: outbound,
		write:    write,
		wait:     wait,
		gwA:      startE2EGateway(t, cfg, gwJS, ing),
		gwB:      startE2EGateway(t, cfg, gwJS, ing),
		gwJS:     gwJS,
		tk:       tenancy.KeyFor(e2eIss, r3CanaryTenant),
		cfg:      cfg,
	}
}

// traced adds an inbound W3C trace context with a canary tracestate, as an
// app's own tracing would; tracestate must never travel any further.
func traced[T any](req *connect.Request[T]) *connect.Request[T] {
	req.Header().Set("traceparent", r3Traceparent)
	req.Header().Set("tracestate", r3CanaryTracestate)
	return req
}

// createThread signs settings for thread and creates it through gateway A.
func (w *r3World) createThread(t *testing.T, thread string, waitSecs, holdSecs uint32) {
	t.Helper()
	s := e2eSettings(1, labels.Label{Level: "internal"}, 5)
	s.Thread = thread
	s.Tenant = r3CanaryTenant
	s.ApprovalWaitSeconds = waitSecs
	s.ApprovalHoldSeconds = holdSecs
	raw := w.app.SignSettings(s)
	w.app.SetSettings(thread, raw)
	if _, err := w.gwA.app.CreateThread(w.ctx, traced(connect.NewRequest(&threadsv1.CreateThreadRequest{Settings: raw}))); err != nil {
		t.Fatalf("CreateThread: %v", err)
	}
}

// newMJTI is a fresh message-token jti.
func (w *r3World) newMJTI() string {
	return fmt.Sprintf("mjti_r3_%d_%d", time.Now().UnixNano(), w.mjtis.Add(1))
}

// messageToken signs a message token for thread over msgs.
func (w *r3World) messageToken(t *testing.T, thread, mjti string, msgs []*v1.Message) string {
	t.Helper()
	now := time.Now()
	return w.app.SignMessage(appauth.MessageToken{
		Iss:             e2eIss,
		Sub:             r3CanarySub,
		Tenant:          r3CanaryTenant,
		Thread:          thread,
		SettingsVersion: 1,
		Messages:        messagesDigestOf(t, msgs),
		JTI:             mjti,
		IAT:             now.Unix(),
		EXP:             now.Unix() + 900,
	})
}

// send starts a run on thread through gw with one user message.
func (w *r3World) send(gw e2eGateway, token, thread string, msgs []*v1.Message) (string, error) {
	res, err := gw.app.SendMessage(w.ctx, traced(appThreadRequest(token, &threadsv1.SendMessageRequest{
		ThreadId: thread,
		Messages: msgs,
	})))
	if err != nil {
		return "", err
	}
	return res.Msg.GetRunId(), nil
}

// start sends one message on thread through gateway A and returns the run id
// and the message token's jti (the run's mjti).
func (w *r3World) start(t *testing.T, thread string) (string, string) {
	t.Helper()
	msgs := []*v1.Message{{Id: "m1", Role: "user", Content: "please act"}}
	mjti := w.newMJTI()
	runID, err := w.send(w.gwA, w.messageToken(t, thread, mjti, msgs), thread, msgs)
	if err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	return runID, mjti
}

// output waits for the run's workflow output.
func (w *r3World) output(t *testing.T, runID string) agent.RunOutput {
	t.Helper()
	deadline := time.Now().Add(e2eRunDeadline)
	for {
		var out agent.RunOutput
		err := w.ing.WorkflowOutput(w.ctx, "Run", runID, &out)
		if err == nil {
			return out
		}
		var httpErr *restatex.HTTPError
		notReady := errors.As(err, &httpErr) && (httpErr.Status == 470 ||
			(httpErr.Status == http.StatusNotFound && strings.Contains(httpErr.Debug(), "invocation not found")))
		if !notReady || time.Now().After(deadline) {
			t.Fatalf("WorkflowOutput(%s): %v", runID, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// accepted returns the signals the fake app accepted for run.
func (w *r3World) accepted(run string) []appfake.Signal {
	var out []appfake.Signal
	for _, s := range w.app.Signals(run) {
		if s.Result == agentsv1.ReportRunSignalResponse_RESULT_ACCEPTED {
			out = append(out, s)
		}
	}
	return out
}

// waitSignals waits until the app accepted n signals for run and returns them
// after a short settle, so an extra signal would show.
func (w *r3World) waitSignals(t *testing.T, run string, n int) []appfake.Signal {
	t.Helper()
	deadline := time.Now().Add(45 * time.Second)
	for {
		if got := w.accepted(run); len(got) >= n {
			time.Sleep(500 * time.Millisecond)
			return w.accepted(run)
		}
		if time.Now().After(deadline) {
			t.Fatalf("run %s: signals %v, want %d", run, r3SignalKinds(w.accepted(run)), n)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func r3SignalKind(s appfake.Signal) string {
	switch {
	case s.Req.GetApprovalRequested() != nil:
		return "approval_requested"
	case s.Req.GetApprovalResolved() != nil:
		return "approval_resolved/" + strings.ToLower(strings.TrimPrefix(s.Req.GetApprovalResolved().GetOutcome().String(), "APPROVAL_OUTCOME_"))
	case s.Req.GetRunStopped() != nil:
		return "run_stopped/" + strings.ToLower(strings.TrimPrefix(s.Req.GetRunStopped().GetReason().String(), "RUN_STOP_REASON_"))
	}
	return "?"
}

func r3SignalKinds(sigs []appfake.Signal) []string {
	out := make([]string, 0, len(sigs))
	for _, s := range sigs {
		out = append(out, r3SignalKind(s))
	}
	return out
}

// requireR3Signals checks the accepted signals' kinds in order, a strictly
// increasing seq, and that every call token bound its body to the run (§17).
func requireR3Signals(t *testing.T, sigs []appfake.Signal, mjti string, want ...string) {
	t.Helper()
	if got := r3SignalKinds(sigs); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("signals = %v, want %v", got, want)
	}
	var last uint64
	for _, s := range sigs {
		if s.Req.GetSeq() <= last {
			t.Errorf("signal seq %d after %d", s.Req.GetSeq(), last)
		}
		last = s.Req.GetSeq()
		if s.Scope != "run.signal" || s.Sig != s.Req.GetSignalId() || s.SSeq != s.Req.GetSeq() ||
			s.MJTI != mjti || s.Req.GetMjti() != mjti {
			t.Errorf("signal %s: token scope %q sig %q sseq %d mjti %q does not bind body %q/%d/%q",
				r3SignalKind(s), s.Scope, s.Sig, s.SSeq, s.MJTI, s.Req.GetSignalId(), s.Req.GetSeq(), s.Req.GetMjti())
		}
	}
}

// finishedNewMessages returns RUN_FINISHED's new_messages for run.
func (w *r3World) finishedNewMessages(t *testing.T, runID string) []map[string]any {
	t.Helper()
	ch, err := events.Replay(w.ctx, w.js, runID, 0)
	if err != nil {
		t.Fatalf("Replay: %v", err)
	}
	for e := range ch {
		if e.Type != events.RunFinished {
			continue
		}
		var p struct {
			NewMessages []map[string]any `json:"new_messages"`
		}
		if err := json.Unmarshal(e.Payload, &p); err != nil {
			t.Fatalf("decode RUN_FINISHED: %v", err)
		}
		return p.NewMessages
	}
	t.Fatalf("run %s published no RUN_FINISHED", runID)
	return nil
}

// applyControl sends one control command through gw and returns its result.
func (w *r3World) applyControl(t *testing.T, gw e2eGateway, raw string) v1.ApplyAppControlResponse_Result {
	t.Helper()
	res, err := gw.control.ApplyAppControl(w.ctx, traced(connect.NewRequest(&v1.ApplyAppControlRequest{Command: raw})))
	if err != nil {
		t.Fatalf("ApplyAppControl: %v", err)
	}
	return res.Msg.GetResult()
}

func r3ToolCall(name, args string) []string {
	quoted, _ := json.Marshal(args)
	return []string{
		`{"choices":[{"index":0,"delta":{"role":"assistant","tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"` + name + `","arguments":` + string(quoted) + `}}]}}]}`,
		`{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`,
	}
}

// TestAppR3EndToEnd drives R3 against the fake app through the real gateways
// and runtime: a signed approval runs the tool; a held run continues with its
// held action first; a thread stop stops a running run; a cancel before start
// is honoured by a second gateway. Then the telemetry canary (review finding
// 15) checks every span, log line and metric label the scenario produced.
func TestAppR3EndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("the R3 end-to-end test needs Docker for Restate")
	}

	exp := tracetest.NewInMemoryExporter()
	t.Cleanup(telemetry.InstallTestExporter(exp))
	collectMetrics, restoreMetrics := telemetry.InstallTestMetricReader()
	t.Cleanup(restoreMetrics)
	var logs logBuffer
	previousLogger := slog.Default()
	slog.SetDefault(slog.New(telemetry.NewLogHandler(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))))
	t.Cleanup(func() { slog.SetDefault(previousLogger) })

	w := startR3World(t)
	// runs maps every run the scenario started to its mjti, for the
	// correlation check.
	runs := map[string]string{}

	t.Run("approve runs the tool", func(t *testing.T) {
		thread := r3Thread("A")
		w.createThread(t, thread, 60, 600)
		args := `{"title":"` + r3CanaryArg + `"}`
		w.write.reset()
		w.llm.script(func(call int) []string {
			if call == 1 {
				return r3ToolCall("write_note", args)
			}
			return e2eText("approved done")
		})
		runID, mjti := w.start(t, thread)
		runs[runID] = mjti
		asked := w.waitSignals(t, runID, 1)[0].Req.GetApprovalRequested()
		if asked == nil || asked.GetTool() != "write_note" || asked.GetArgumentsJson() != args {
			t.Fatalf("first signal = %v, want approval_requested for write_note %s", asked, args)
		}
		raw := w.app.Approval(appfake.ApprovalSpec{
			Tenant: r3CanaryTenant, Thread: thread, MJTI: mjti, Run: runID,
			Approval: asked.GetApprovalId(), ActionHash: asked.GetActionHash(), Approver: r3CanaryApprover,
		})
		if _, err := w.gwA.runs.Approve(w.ctx, traced(connect.NewRequest(&v1.ApproveRequest{
			RunId: runID, ApprovalId: asked.GetApprovalId(), Approved: true, AppApproval: raw,
		}))); err != nil {
			t.Fatalf("Approve: %v", err)
		}
		out := w.output(t, runID)
		if out.StopReason != "final" || out.Final != "approved done" {
			t.Fatalf("run output = %+v, want final approved done", out)
		}
		if got, _ := w.write.calls(); len(got) != 1 || got[0] != args {
			t.Errorf("write_note calls = %v, want one with %s", got, args)
		}
		requireR3Signals(t, w.waitSignals(t, runID, 2), mjti, "approval_requested", "approval_resolved/decided")
	})

	t.Run("held run continues with the held action first", func(t *testing.T) {
		thread := r3Thread("B")
		w.createThread(t, thread, 1, 600)
		heldArgs := `{"title":"` + r3CanaryHeldArg + `"}`
		w.write.reset()
		w.llm.script(func(call int) []string {
			if call == 1 {
				return r3ToolCall("write_note", heldArgs)
			}
			return e2eText("continued")
		})
		runID, mjti := w.start(t, thread)
		runs[runID] = mjti
		if out := w.output(t, runID); out.StopReason != "awaiting_approval" {
			t.Fatalf("held run StopReason = %q, want awaiting_approval", out.StopReason)
		}
		held := w.waitSignals(t, runID, 2)
		requireR3Signals(t, held, mjti, "approval_requested", "approval_resolved/held")
		asked := held[0].Req.GetApprovalRequested()
		if asked.GetArgumentsJson() != heldArgs {
			t.Errorf("approval_requested arguments = %s, want %s", asked.GetArgumentsJson(), heldArgs)
		}
		if got, _ := w.write.calls(); len(got) != 0 {
			t.Fatalf("write_note ran %d times before the continuation", len(got))
		}

		newMJTI := w.newMJTI()
		token := w.messageToken(t, thread, newMJTI, nil)
		command := w.app.Approval(appfake.ApprovalSpec{
			Tenant: r3CanaryTenant, Thread: thread, MJTI: mjti, Run: runID,
			Approval: asked.GetApprovalId(), ActionHash: asked.GetActionHash(), Approver: r3CanaryApprover,
		})
		res, err := w.gwA.app.SendMessage(w.ctx, traced(appThreadRequest(token, &threadsv1.SendMessageRequest{
			ThreadId:     thread,
			Continuation: &threadsv1.Continuation{PrevRunId: runID, AppApproval: command},
		})))
		if err != nil {
			t.Fatalf("continuation SendMessage: %v", err)
		}
		newRun := res.Msg.GetRunId()
		runs[newRun] = newMJTI
		out := w.output(t, newRun)
		if out.StopReason != "final" || out.Final != "continued" {
			t.Fatalf("continuation output = %+v, want final continued", out)
		}
		gotArgs, seenModel := w.write.calls()
		if len(gotArgs) != 1 || gotArgs[0] != heldArgs {
			t.Errorf("held action calls = %v, want one with the held arguments %s", gotArgs, heldArgs)
		}
		if len(seenModel) != 1 || seenModel[0] != 1 {
			t.Errorf("model calls before the held action = %v, want [1]: the continuation runs it before its own model call", seenModel)
		}
		msgs := w.finishedNewMessages(t, newRun)
		if len(msgs) == 0 || msgs[0]["role"] != "tool" || msgs[0]["toolCallId"] != "call_1" {
			t.Errorf("RUN_FINISHED new_messages = %v, want the held call's tool result first", msgs)
		}
		requireR3Signals(t, w.waitSignals(t, runID, 3), mjti,
			"approval_requested", "approval_resolved/held", "approval_resolved/decided")
		if got := w.accepted(newRun); len(got) != 0 {
			t.Errorf("continuation run signals = %v, want none for a normal finish", r3SignalKinds(got))
		}
	})

	t.Run("thread stop stops a running run", func(t *testing.T) {
		thread := r3Thread("C")
		w.createThread(t, thread, 60, 600)
		w.llm.script(func(call int) []string {
			if call == 1 {
				return r3ToolCall("wait_here", "{}")
			}
			return e2eText("unreached after the stop")
		})
		runID, mjti := w.start(t, thread)
		runs[runID] = mjti
		select {
		case <-w.wait.started:
		case <-w.ctx.Done():
			t.Fatal("the run never started its tool")
		}
		raw, seq := w.app.Control(appfake.ControlSpec{
			Tenant: r3CanaryTenant, Action: "stop", Reason: r3CanaryReason,
			Target: appauth.ControlTarget{Kind: "thread", ID: thread},
		})
		if got := w.applyControl(t, w.gwA, raw); got != v1.ApplyAppControlResponse_RESULT_APPLIED {
			t.Fatalf("thread stop seq %d = %v, want applied", seq, got)
		}
		w.wait.open()
		out := w.output(t, runID)
		if out.StopReason != "stopped_by_app" {
			t.Fatalf("StopReason = %q, want stopped_by_app", out.StopReason)
		}
		// An app control stop is the app's kill switch, not a cancel: the
		// run stops with policy and lands (Change P-3, SIG-34).
		sigs := w.waitSignals(t, runID, 1)
		requireR3Signals(t, sigs, mjti, "run_stopped/policy")
		stopped := sigs[0].Req.GetRunStopped()
		if stopped.GetOutcome() != agentsv1.RunStopOutcome_RUN_STOP_OUTCOME_STOPPED {
			t.Errorf("run_stopped outcome = %v, want stopped for policy", stopped.GetOutcome())
		}
		rec, err := w.records.Get(w.ctx, w.tk, runID)
		if err != nil {
			t.Fatalf("run record: %v", err)
		}
		if want := strings.ToLower(strings.TrimPrefix(stopped.GetReason().String(), "RUN_STOP_REASON_")); rec.State != runrecord.StateFinished || rec.StopReason != want {
			t.Errorf("run record state %q StopReason = %q, want finished with %q as run_stopped says", rec.State, rec.StopReason, want)
		}
		// The stopped run is finished, so a cancel_run of its mjti is stale
		// (§10a.5).
		cancelRaw, _ := w.app.Control(appfake.ControlSpec{
			Tenant: r3CanaryTenant, Action: "cancel_run",
			Target: appauth.ControlTarget{Kind: "thread", ID: thread, MJTI: mjti},
		})
		if got := w.applyControl(t, w.gwA, cancelRaw); got != v1.ApplyAppControlResponse_RESULT_STALE {
			t.Errorf("cancel_run of the stopped run = %v, want stale", got)
		}
		// The resume follows the stop with the next seq of the same target.
		resume, resumeSeq := w.app.Control(appfake.ControlSpec{
			Tenant: r3CanaryTenant, Action: "resume", Target: appauth.ControlTarget{Kind: "thread", ID: thread},
		})
		if got := w.applyControl(t, w.gwA, resume); got != v1.ApplyAppControlResponse_RESULT_APPLIED || resumeSeq != seq+1 {
			t.Errorf("resume seq %d = %v, want applied with seq %d", resumeSeq, got, seq+1)
		}
	})

	t.Run("cancel before start is refused at a second gateway", func(t *testing.T) {
		thread := r3Thread("D")
		w.createThread(t, thread, 60, 600)
		msgs := []*v1.Message{{Id: "m1", Role: "user", Content: "never run"}}
		mjti := w.newMJTI()
		token := w.messageToken(t, thread, mjti, msgs)
		raw, _ := w.app.Control(appfake.ControlSpec{
			Tenant: r3CanaryTenant, Action: "cancel_run",
			Target: appauth.ControlTarget{Kind: "thread", ID: thread, MJTI: mjti},
		})
		if got := w.applyControl(t, w.gwA, raw); got != v1.ApplyAppControlResponse_RESULT_APPLIED {
			t.Fatalf("cancel_run on gateway A = %v, want applied", got)
		}
		w.llm.script(func(int) []string { return e2eText("must not run") })
		_, err := w.send(w.gwB, token, thread, msgs)
		if connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Fatalf("SendMessage on gateway B code = %v (err %v), want FailedPrecondition", connect.CodeOf(err), err)
		}
		at := appauth.InternalThreadID(e2eIss, thread)
		if run, err := w.records.RunForMJTI(w.ctx, w.tk, at, mjti); !errors.Is(err, runrecord.ErrNotFound) {
			t.Errorf("RunForMJTI = %q, %v; want no run for the cancelled mjti", run, err)
		}
		if n := w.llm.count(); n != 0 {
			t.Errorf("model calls = %d, want none", n)
		}
		for _, s := range w.app.AllSignals() {
			if s.Req.GetMjti() == mjti {
				t.Errorf("signal %s for the cancelled mjti, want none", r3SignalKind(s))
			}
		}
	})

	// Let the last spans, logs and signal deliveries settle before reading the
	// sinks.
	time.Sleep(time.Second)
	assertR3Telemetry(t, w, exp, collectMetrics(), logs.String(), runs)
}

// assertR3Telemetry is the canary check (finding 15): no canary in any span,
// metric label or log line; correlation_id is the run's mjti wherever it
// appears; and no outbound request carried tracestate.
func assertR3Telemetry(t *testing.T, w *r3World, exp *tracetest.InMemoryExporter, points []telemetry.TestMetricPoint, logText string, runs map[string]string) {
	t.Helper()
	// An empty sink would make every check below vacuous.
	if len(exp.GetSpans()) == 0 || len(points) == 0 || strings.TrimSpace(logText) == "" {
		t.Fatalf("telemetry sinks: %d spans, %d metric points, %d log bytes; want all non-empty",
			len(exp.GetSpans()), len(points), len(logText))
	}
	assertNoTelemetryLeaks(t, exp, points, logText, r3Canaries()...)

	mjtis := map[string]bool{}
	for _, m := range runs {
		mjtis[m] = true
	}
	runSpans := map[string]bool{}
	for _, s := range exp.GetSpans() {
		corr, hasCorr := spanAttr(s, telemetry.AttrCorrelationID)
		if hasCorr && !mjtis[corr] {
			t.Errorf("span %q correlation_id = %q, not an mjti of the scenario", s.Name, corr)
		}
		runID, hasRun := spanAttr(s, telemetry.AttrRunID)
		if s.Name != "run" || !hasRun {
			continue
		}
		want, known := runs[runID]
		if !known {
			continue
		}
		runSpans[runID] = true
		if corr != want {
			t.Errorf("run span of %s correlation_id = %q, want its mjti %q", runID, corr, want)
		}
	}
	for runID := range runs {
		if !runSpans[runID] {
			t.Errorf("no exported run span for run %s", runID)
		}
	}
	problems, paired := r3LogCorrelationProblems(logText, runs)
	for _, problem := range problems {
		t.Error(problem)
	}
	if paired == 0 {
		t.Error("no log line named a scenario run with its correlation_id; the pair check covered nothing")
	}

	if got := w.llm.tracestateValues(); len(got) != 0 {
		t.Errorf("model requests carried tracestate %v", got)
	}
	if got := w.outbound.values(); len(got) != 0 {
		t.Errorf("Restate ingress requests carried tracestate %v", got)
	}
	for _, c := range w.app.Calls() {
		if c.Tracestate != "" {
			t.Errorf("app %s call carried tracestate %q", c.Method, c.Tracestate)
		}
	}
	signals := w.app.AllSignals()
	if len(signals) == 0 {
		t.Error("the app received no signals; the tracestate check covered nothing")
	}
	for _, s := range signals {
		if s.Tracestate != "" {
			t.Errorf("signal %s carried tracestate %q", r3SignalKind(s), s.Tracestate)
		}
	}
}

// tracestateValues returns every tracestate header a model request carried.
func (m *e2eLLM) tracestateValues() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.tracestates...)
}

// r3LogCorrelationProblems checks every captured log line's correlation_id: a
// line that names one of the scenario's runs must carry that run's own mjti,
// and any other line's correlation_id must be an mjti of the scenario.
func r3LogCorrelationProblems(logText string, runs map[string]string) (problems []string, paired int) {
	mjtis := map[string]bool{}
	for _, m := range runs {
		mjtis[m] = true
	}
	for _, line := range strings.Split(strings.TrimSpace(logText), "\n") {
		if line == "" {
			continue
		}
		var doc map[string]any
		if err := json.Unmarshal([]byte(line), &doc); err != nil {
			continue // assertNoTelemetryLeaks already failed on it
		}
		corr, hasCorr := doc[telemetry.AttrCorrelationID].(string)
		// Log lines name the run under the log allow-list's "run" key (spans
		// use agentruntime.run_id); accept either.
		runID, named := doc["run"].(string)
		if !named {
			runID, named = doc[telemetry.AttrRunID].(string)
		}
		if named {
			if want, known := runs[runID]; known {
				paired++
				if !hasCorr {
					problems = append(problems, fmt.Sprintf("log line of run %s carries no correlation_id: %s", runID, line))
				} else if corr != want {
					problems = append(problems, fmt.Sprintf("log line of run %s correlation_id = %q, want its mjti %q: %s", runID, corr, want, line))
				}
				continue
			}
		}
		if hasCorr && !mjtis[corr] {
			problems = append(problems, fmt.Sprintf("log line correlation_id = %q, not an mjti of the scenario: %s", corr, line))
		}
	}
	return problems, paired
}
