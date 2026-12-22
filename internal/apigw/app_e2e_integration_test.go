package apigw_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/nats-io/nats.go/jetstream"
	restate "github.com/restatedev/sdk-go"

	threadsv1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/threads/v1"
	threadsv1connect "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/threads/v1/v1connect"
	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1/agentruntimev1connect"
	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/apigw"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/appclient"
	"github.com/laenenai/agent-runtime/internal/appfake"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/callerauth/callerauthtest"
	"github.com/laenenai/agent-runtime/internal/controls"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/inputfetch"
	"github.com/laenenai/agent-runtime/internal/keyring"
	"github.com/laenenai/agent-runtime/internal/labels"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
	"github.com/laenenai/agent-runtime/internal/toolauth"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// The end-to-end test's App identity. The thread, tenant, space, owner and
// person ids have App's shape; the raw thread id must never appear in an error
// the gateway returns.
const (
	e2eIss         = "https://app.e2e.example"
	e2eDeployment  = "agent-runtime:test"
	e2eOther       = "agent-runtime:other"
	e2eThread      = "thr_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
	e2eTenant      = "org_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
	e2eSpace       = "spc_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
	e2eOwner       = "idn_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
	e2ePerson      = "idn_01JFQ7Z8K3M9X2C4V6B8N0P1R4"
	e2eModel       = "test-model"
	e2eRunDeadline = 2 * time.Minute
)

// e2eLLM is a LiteLLM stand-in whose answers the test scripts per run. Each run
// resets the call count, so a script reads "the nth model call of this run".
type e2eLLM struct {
	mu      sync.Mutex
	calls   int
	bodies  [][]byte
	respond func(call int) []string
	// tracestates holds every non-empty tracestate header a model request
	// carried; the runtime must never send one.
	tracestates []string
}

func newE2ELLM(t *testing.T) (*e2eLLM, *httptest.Server) {
	t.Helper()
	m := &e2eLLM{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		var body json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		m.mu.Lock()
		m.calls++
		n, respond := m.calls, m.respond
		m.bodies = append(m.bodies, body)
		if ts := r.Header.Get("tracestate"); ts != "" {
			m.tracestates = append(m.tracestates, ts)
		}
		m.mu.Unlock()
		if respond == nil {
			http.Error(w, "no script", http.StatusInternalServerError)
			return
		}
		chunks := respond(n)
		w.Header().Set("Content-Type", "text/event-stream")
		var b strings.Builder
		for _, chunk := range chunks {
			b.WriteString("data: ")
			b.WriteString(chunk)
			b.WriteString("\n\n")
		}
		b.WriteString("data: [DONE]\n\n")
		_, _ = w.Write([]byte(b.String()))
	}))
	t.Cleanup(srv.Close)
	return m, srv
}

// script sets the answers for the next run and resets its call count.
func (m *e2eLLM) script(respond func(call int) []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = 0
	m.bodies = nil
	m.respond = respond
}

// count is the number of model calls of the current run.
func (m *e2eLLM) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.calls
}

// firstBody is the current run's first model request.
func (m *e2eLLM) firstBody() []byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.bodies) == 0 {
		return nil
	}
	return m.bodies[0]
}

func e2eToolCall(name string) []string {
	return []string{
		`{"choices":[{"index":0,"delta":{"role":"assistant","tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"` + name + `","arguments":"{}"}}]}}]}`,
		`{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`,
	}
}

func e2eText(content string) []string {
	return []string{
		`{"choices":[{"index":0,"delta":{"role":"assistant","content":"` + content + `"}}]}`,
		`{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`,
	}
}

// e2eNoopTool is a local tool the scripted model calls between two steps.
type e2eNoopTool struct{}

func (e2eNoopTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "noop",
		Description: "Do nothing.",
		Parameters:  json.RawMessage(`{"type":"object","properties":{}}`),
	}
}

func (e2eNoopTool) Kind() tools.Kind { return tools.KindLocal }

func (e2eNoopTool) Approval() bool { return false }

func (e2eNoopTool) Invoke(context.Context, tools.Env, json.RawMessage) (tools.Result, error) {
	return tools.Result{Content: "ok"}, nil
}

// e2eSettings is one version of the thread's settings as App signs them.
func e2eSettings(version uint64, ceiling labels.Label, modelCalls uint32) appauth.Settings {
	return appauth.Settings{
		Iss:     e2eIss,
		Aud:     e2eDeployment,
		Thread:  e2eThread,
		Tenant:  e2eTenant,
		Space:   e2eSpace,
		Owner:   e2eOwner,
		IAT:     time.Now().Unix(),
		Version: version,
		Ceiling: ceiling,
		Limits: appauth.Limits{
			ModelCalls:         modelCalls,
			Seconds:            60,
			MaxApprovalsPerRun: 1,
			MaxRunSeconds:      600,
		},
		ApprovalWaitSeconds: 10,
		ApprovalHoldSeconds: 600,
		ModelPolicy:         appauth.ModelPolicy{AllowedClasses: []string{"MODEL_CLASS_LOCAL"}},
	}
}

// e2eRegistry loads an issuer file that trusts the fake App for deployment.
func e2eRegistry(t *testing.T, app *appfake.App, deployment string) *appauth.Registry {
	t.Helper()
	path := filepath.Join(t.TempDir(), "issuers.yaml")
	doc := fmt.Sprintf("deployment_id: %q\nissuers:\n  - iss: %q\n    name: app\n    jwks_url: %q\n    dev: true\n    capabilities:\n      context:\n        endpoint: %q\n        audience: kin-skills\n      signals:\n        endpoint: %q\n        audience: signals-aud\n      landing:\n        endpoint: %q\n        audience: landing-aud\n",
		deployment, e2eIss, app.JWKSURL(), app.Endpoint(), app.Endpoint(), app.Endpoint())
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatalf("write issuer file: %v", err)
	}
	reg, err := appauth.LoadIssuers(path, false)
	if err != nil {
		t.Fatalf("load issuers: %v", err)
	}
	return reg
}

// e2eGateway is one apigw instance: the App-facing thread service and the
// runtime's run and control services.
type e2eGateway struct {
	app     threadsv1connect.ThreadServiceClient
	runs    agentruntimev1connect.RunServiceClient
	control agentruntimev1connect.ControlServiceClient
}

func startE2EGateway(t *testing.T, cfg apigw.Config, js jetstream.JetStream, ing *restatex.Ingress) e2eGateway {
	t.Helper()
	srv := httptest.NewServer(apigw.New(cfg, js, ing))
	t.Cleanup(srv.Close)
	hc := srv.Client()
	return e2eGateway{
		app:     threadsv1connect.NewThreadServiceClient(hc, srv.URL),
		runs:    agentruntimev1connect.NewRunServiceClient(hc, srv.URL),
		control: agentruntimev1connect.NewControlServiceClient(hc, srv.URL),
	}
}

// e2eWorld is the whole R1 slice: a fake App, the runtime's call-token signer,
// NATS, Restate with the real Thread, ThreadIndex and Run, and gateways.
type e2eWorld struct {
	app      *appfake.App
	signer   *toolauth.Signer
	registry *appauth.Registry
	client   *appclient.Client
	// inputs serves the presigned-URL inputs a message stages, the way the
	// development issuer's /input does.
	inputSrv *httptest.Server
	inputs   *inputfetch.Fetcher
	llm      *e2eLLM
	ing      restatex.Ingress
	js       jetstream.JetStream
	keys     keyring.KeyManager
	replay   authn.ReplayCache
	ctl      *controls.Watcher
	jtis     int
}

func startE2EWorld(t *testing.T) *e2eWorld {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate runtime key: %v", err)
	}
	signer := toolauth.NewSigner(priv, "runtime-e2e")
	runtimeJWKS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(signer.JWKS())
	}))
	t.Cleanup(runtimeJWKS.Close)

	app := appfake.Start(t, appfake.Options{
		Iss:            e2eIss,
		DeploymentID:   e2eDeployment,
		RuntimeJWKSURL: runtimeJWKS.URL,
	})
	client, err := appclient.New(app.Endpoint(), nil)
	if err != nil {
		t.Fatalf("app client: %v", err)
	}

	// The input server stands in for the app's storage: every input a message
	// names is served from it and fetched through the same policy the runtime
	// applies in production.
	inputSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch strings.TrimPrefix(r.URL.Path, "/") {
		case "brief.txt":
			_, _ = w.Write([]byte("brief"))
		case "salaries.txt":
			_, _ = w.Write([]byte("salaries"))
		case "secret.txt":
			_, _ = w.Write([]byte("secret"))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(inputSrv.Close)
	inputURL, err := url.Parse(inputSrv.URL)
	if err != nil {
		t.Fatalf("parse input server URL: %v", err)
	}
	inputs := inputfetch.New(inputfetch.Config{
		AllowedHosts: []string{inputURL.Hostname()},
		AllowPrivate: true,
	})

	_, js := testenv.NATS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	replay, err := authn.NewNATSReplayCache(ctx, js, 1)
	if err != nil {
		t.Fatalf("NewNATSReplayCache: %v", err)
	}
	keys := testenv.Keys(t)

	ctlCtx, ctlCancel := context.WithCancel(context.Background())
	t.Cleanup(ctlCancel)
	ctl, err := controls.NewWatcher(ctlCtx, js)
	if err != nil {
		t.Fatalf("controls.NewWatcher: %v", err)
	}
	select {
	case <-ctl.Ready():
	case <-time.After(30 * time.Second):
		t.Fatal("controls watcher never became ready")
	}

	model, llmSrv := newE2ELLM(t)
	run := &agent.RunWorkflow{
		LLM:          llm.NewOpenAICompatible(llmSrv.URL, "test-key", nil),
		Model:        e2eModel,
		Models:       []string{e2eModel},
		ModelClasses: map[string]string{e2eModel: agent.ModelClassLocal},
		MaxSteps:     10,
		Registry:     tools.NewRegistry(e2eNoopTool{}),
		Pub:          events.NewPublisher(js),
		Audit:        js,
		Keys:         keys,
		Controls:     ctl,
	}
	ing := testenv.RestateEndpoint(t,
		restate.Reflect(run),
		restate.Reflect(&agent.ThreadObject{}),
		restate.Reflect(&agent.ThreadGate{Callers: callerauthtest.Verifier()}),
		restate.Reflect(&agent.ThreadIndexObject{}),
	)

	return &e2eWorld{
		app:      app,
		signer:   signer,
		registry: e2eRegistry(t, app, e2eDeployment),
		client:   client,
		inputSrv: inputSrv,
		inputs:   inputs,
		llm:      model,
		ing:      ing,
		js:       js,
		keys:     keys,
		replay:   replay,
		ctl:      ctl,
	}
}

// gateway starts one apigw instance of this deployment. Every instance shares
// the NATS replay store, as replicas in front of one deployment do.
func (w *e2eWorld) gateway(t *testing.T) e2eGateway {
	t.Helper()
	return startE2EGateway(t, apigw.Config{
		App:          w.registry,
		DeploymentID: e2eDeployment,
		AppSigner:    w.signer,
		Replay:       w.replay,
		Keys:         w.keys,
		Inputs:       w.inputs,
	}, w.js, &w.ing)
}

// e2eSendDigest is the messages digest of the single message e2eSend carries.
func e2eSendDigest(t *testing.T) string {
	t.Helper()
	return messagesDigestOf(t, []*v1.Message{{Id: "m1", Role: "user", Content: "summarise"}})
}

// message signs a fresh message token for the thread.
func (w *e2eWorld) message(version uint64, inputs, messagesDigest string) string {
	w.jtis++
	now := time.Now()
	return w.app.SignMessage(appauth.MessageToken{
		Iss:             e2eIss,
		Sub:             e2ePerson,
		Tenant:          e2eTenant,
		Thread:          e2eThread,
		SettingsVersion: version,
		Inputs:          inputs,
		Messages:        messagesDigest,
		JTI:             fmt.Sprintf("jti_e2e_%d_%d", now.UnixNano(), w.jtis),
		IAT:             now.Unix(),
		EXP:             now.Unix() + 900,
	})
}

// runOutput waits for the run's workflow output. The Run workflow clears the
// thread's active-run slot before it returns, so the next message may follow.
func (w *e2eWorld) runOutput(ctx context.Context, t *testing.T, runID string) agent.RunOutput {
	t.Helper()
	deadline := time.Now().Add(e2eRunDeadline)
	for {
		var out agent.RunOutput
		err := w.ing.WorkflowOutput(ctx, "Run", runID, &out)
		if err == nil {
			return out
		}
		var httpErr *restatex.HTTPError
		if !errors.As(err, &httpErr) {
			t.Fatalf("WorkflowOutput(%s): %v", runID, err)
		}
		notReady := httpErr.Status == 470 ||
			(httpErr.Status == http.StatusNotFound && strings.Contains(httpErr.Body, "invocation not found"))
		if !notReady || time.Now().After(deadline) {
			t.Fatalf("WorkflowOutput(%s): %v", runID, err)
		}
		select {
		case <-ctx.Done():
			t.Fatalf("WorkflowOutput(%s): %v", runID, ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// storedVersion reads the thread's newest verified settings version.
func (w *e2eWorld) storedVersion(ctx context.Context, t *testing.T) uint64 {
	t.Helper()
	key := agent.ThreadKey(tenancy.KeyFor(e2eIss, e2eTenant), appauth.InternalThreadID(e2eIss, e2eThread))
	var got appauth.Settings
	if err := w.ing.Call(ctx, "Thread", key, "Settings", nil, &got); err != nil {
		t.Fatalf("Settings: %v", err)
	}
	return got.Version
}

// settingsCalls counts the fake App's GetThreadSettings requests.
func (w *e2eWorld) settingsCalls() int {
	n := 0
	for _, c := range w.app.Calls() {
		if c.Method == "GetThreadSettings" {
			n++
		}
	}
	return n
}

// requireRefusal asserts a refusal's code and that its message never carries
// App's raw thread id.
func requireRefusal(t *testing.T, what string, err error, want connect.Code) {
	t.Helper()
	if code := connect.CodeOf(err); code != want {
		t.Fatalf("%s: code = %v, want %v (err: %v)", what, code, want, err)
	}
	if strings.Contains(err.Error(), e2eThread) {
		t.Fatalf("%s: the error names App's raw thread id", what)
	}
}

// e2eInput is one input the world's input server serves, with the manifest
// entry the message token commits to for it. The caller names the content the
// sha256 claims, which is the served body unless a case deliberately lies.
func (w *e2eWorld) input(t *testing.T, name, content, level string, compartments []string) (*v1.InputFile, appauth.InputEntry) {
	t.Helper()
	label, err := labels.Parse(level, compartments)
	if err != nil {
		t.Fatalf("test label: %v", err)
	}
	sum := sha256.Sum256([]byte(content))
	sha := hex.EncodeToString(sum[:])
	file := &v1.InputFile{
		Name:         name,
		Url:          w.inputSrv.URL + "/" + name,
		Sha256:       sha,
		Level:        level,
		Compartments: compartments,
	}
	return file, appauth.InputEntry{Set: "input", Name: name, SHA256: sha, Label: label}
}

// e2eSend builds one app SendMessage for the thread: the one message and the
// inputs the token commits to.
func e2eSend(token string, input ...*v1.InputFile) *connect.Request[threadsv1.SendMessageRequest] {
	return appThreadRequest(token, &threadsv1.SendMessageRequest{
		ThreadId:   e2eThread,
		Messages:   []*v1.Message{{Id: "m1", Role: "user", Content: "summarise"}},
		InputFiles: input,
	})
}

// TestAppR1EndToEnd drives the R1 slice against the fake App: CreateThread from
// a App-signed document, SendMessage with a message token and two labelled
// inputs, a completed run, a tightening that applies mid-run, a message naming
// newer settings that the runtime fetches with a call token, replay across two
// gateway instances, and a second deployment that refuses every object signed
// for this one.
func TestAppR1EndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("the end-to-end test needs Docker for Restate")
	}
	w := startE2EWorld(t)
	gwA := w.gateway(t)
	gwB := w.gateway(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	hr := labels.Label{Level: "confidential", Compartments: []string{"hr"}}

	// 1. App signs the thread's first settings and creates the thread.
	v1Settings := e2eSettings(1, hr, 5)
	v1Raw := w.app.SignSettings(v1Settings)
	w.app.SetSettings(e2eThread, v1Raw)
	created, err := gwA.app.CreateThread(ctx, connect.NewRequest(&threadsv1.CreateThreadRequest{Settings: v1Raw}))
	if err != nil {
		t.Fatalf("CreateThread: %v", err)
	}
	if created.Msg.GetThreadId() != e2eThread || created.Msg.GetSettingsVersion() != 1 {
		t.Fatalf("CreateThread answered version %d, want the thread at version 1", created.Msg.GetSettingsVersion())
	}

	// SET-1: the same version with different content is refused; the identical
	// document is App's outbox retry and is a no-op.
	same := v1Settings
	same.Limits.ModelCalls = 4
	_, err = gwA.app.UpdateThreadSettings(ctx, connect.NewRequest(&threadsv1.UpdateThreadSettingsRequest{
		Settings: w.app.SignSettings(same),
	}))
	requireRefusal(t, "UpdateThreadSettings at the stored version", err, connect.CodeFailedPrecondition)
	if _, err := gwA.app.UpdateThreadSettings(ctx, connect.NewRequest(&threadsv1.UpdateThreadSettingsRequest{
		Settings: v1Raw,
	})); err != nil {
		t.Fatalf("identical UpdateThreadSettings: %v", err)
	}

	// 2. A message with two labelled inputs. The token commits to the input
	// manifest; the start label is their join, which the ceiling covers.
	brief, briefEntry := w.input(t, "brief.txt", "brief", "internal", nil)
	salaries, salariesEntry := w.input(t, "salaries.txt", "salaries", "confidential", []string{"hr"})
	digest := inputsDigest(t, briefEntry, salariesEntry)
	first := w.message(1, digest, e2eSendDigest(t))
	w.llm.script(func(call int) []string {
		if call == 1 {
			return e2eToolCall("noop")
		}
		return e2eText("done")
	})
	sent, err := gwA.app.SendMessage(ctx, e2eSend(first, brief, salaries))
	if err != nil {
		t.Fatalf("SendMessage: %v", err)
	}

	// 3. The run completes under the thread's settings.
	out := w.runOutput(ctx, t, sent.Msg.GetRunId())
	if out.StopReason != "final" {
		t.Fatalf("first run StopReason = %q, want final", out.StopReason)
	}
	if got := w.llm.count(); got != 2 {
		t.Fatalf("first run model calls = %d, want 2", got)
	}
	if body := string(w.llm.firstBody()); !strings.Contains(body, "/workspace/brief.txt") ||
		!strings.Contains(body, "/workspace/salaries.txt") {
		t.Fatal("the model was not told about both staged inputs")
	}

	// 5. REP-1: a second gateway instance sharing NATS refuses the replayed
	// message token, and so does the first.
	_, err = gwB.app.SendMessage(ctx, e2eSend(first, brief, salaries))
	requireRefusal(t, "replay at the second gateway", err, connect.CodeUnauthenticated)
	_, err = gwA.app.SendMessage(ctx, e2eSend(first, brief, salaries))
	requireRefusal(t, "replay at the first gateway", err, connect.CodeUnauthenticated)

	// INP-1: a manifest that does not hash to the token's inputs claim. The
	// request's brief claims another content, so the recomputed manifest
	// differs and nothing is fetched.
	changed, _ := w.input(t, "brief.txt", "changed", "internal", nil)
	_, err = gwB.app.SendMessage(ctx, e2eSend(w.message(1, digest, e2eSendDigest(t)), changed, salaries))
	requireRefusal(t, "changed input", err, connect.CodeUnauthenticated)

	// A start label above the ceiling is refused before any run starts.
	secret, secretEntry := w.input(t, "secret.txt", "secret", "restricted", nil)
	_, err = gwB.app.SendMessage(ctx, e2eSend(w.message(1, inputsDigest(t, secretEntry), e2eSendDigest(t)), secret))
	requireRefusal(t, "input above the ceiling", err, connect.CodeFailedPrecondition)

	// Tightening mid-run: App lowers model_calls to 1 while the run's first
	// model call is in flight. The run stops before its second step.
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	w.llm.script(func(call int) []string {
		if call == 1 {
			entered <- struct{}{}
			select {
			case <-release:
			case <-time.After(e2eRunDeadline):
			}
			return e2eToolCall("noop")
		}
		return e2eText("done")
	})
	second, err := gwB.app.SendMessage(ctx, e2eSend(w.message(1, "", e2eSendDigest(t))))
	if err != nil {
		t.Fatalf("second SendMessage: %v", err)
	}
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatalf("the second run's first model call never started: %v", ctx.Err())
	}
	v2Settings := e2eSettings(2, hr, 1)
	v2Raw := w.app.SignSettings(v2Settings)
	w.app.SetSettings(e2eThread, v2Raw)
	updated, err := gwA.app.UpdateThreadSettings(ctx, connect.NewRequest(&threadsv1.UpdateThreadSettingsRequest{
		Settings: v2Raw,
	}))
	if err != nil {
		t.Fatalf("UpdateThreadSettings v2: %v", err)
	}
	if updated.Msg.GetSettingsVersion() != 2 {
		t.Fatalf("UpdateThreadSettings answered version %d, want 2", updated.Msg.GetSettingsVersion())
	}
	close(release)
	out = w.runOutput(ctx, t, second.Msg.GetRunId())
	if out.StopReason != "limit_steps" {
		t.Fatalf("tightened run StopReason = %q, want limit_steps", out.StopReason)
	}
	if got := w.llm.count(); got != 1 {
		t.Fatalf("tightened run model calls = %d, want 1: the tightening applies from the next step", got)
	}

	// Newer settings: App has signed v3, which loosens model_calls again, but
	// its outbox has not delivered it yet. A message token naming v3 makes the
	// runtime fetch it with a call token before the run starts, and the run
	// runs under v3: a loosening applies from the next run.
	v3Settings := e2eSettings(3, hr, 5)
	v3Raw := w.app.SignSettings(v3Settings)
	w.app.SetSettings(e2eThread, v3Raw)
	if calls := w.settingsCalls(); calls != 0 {
		t.Fatalf("GetThreadSettings calls before the newer message = %d, want 0", calls)
	}
	w.llm.script(func(call int) []string {
		if call == 1 {
			return e2eToolCall("noop")
		}
		return e2eText("done")
	})
	third, err := gwA.app.SendMessage(ctx, e2eSend(w.message(3, "", e2eSendDigest(t))))
	if err != nil {
		t.Fatalf("SendMessage naming v3: %v", err)
	}
	if calls := w.app.Calls(); len(calls) != 1 || calls[0].Method != "GetThreadSettings" || calls[0].Scope != "threads.settings" {
		t.Fatalf("App calls = %+v, want one GetThreadSettings with scope threads.settings", calls)
	}
	out = w.runOutput(ctx, t, third.Msg.GetRunId())
	if out.StopReason != "final" {
		t.Fatalf("v3 run StopReason = %q, want final: the run must use the newer settings it was started with", out.StopReason)
	}
	if got := w.llm.count(); got != 2 {
		t.Fatalf("v3 run model calls = %d, want 2", got)
	}
	if got := w.storedVersion(ctx, t); got != 3 {
		t.Fatalf("stored settings version = %d, want 3: the runtime keeps its newest verified copy", got)
	}

	// 4. A call token minted for GetThreadSettings is accepted by the fake App,
	// and the document it answers verifies.
	call, err := appauth.MintCall(w.signer, e2eDeployment, appauth.RunBinding{
		App:    tenancy.IssuerKeyFor(e2eIss).String(),
		Sub:    e2ePerson,
		Tenant: e2eTenant,
		Thread: e2eThread,
		Space:  e2eSpace,
		MJTI:   "jti_e2e_binding",
	}, "kin-skills", "threads.settings", appauth.Act{Kind: "runtime", Name: "agent-runtime"}, time.Now())
	if err != nil {
		t.Fatalf("MintCall: %v", err)
	}
	fetched, err := w.client.GetThreadSettings(ctx, call, e2eThread)
	if err != nil {
		t.Fatalf("GetThreadSettings with a minted call token: %v", err)
	}
	got, err := w.registry.VerifySettings(ctx, fetched, time.Now())
	if err != nil {
		t.Fatalf("VerifySettings of App's answer: %v", err)
	}
	if got.Version != 3 {
		t.Fatalf("App answered version %d, want 3", got.Version)
	}

	// 6. DEP-1..3: a deployment with another id refuses the settings document
	// and the message token signed for this one, through its registry and its
	// gateway.
	otherReg := e2eRegistry(t, w.app, e2eOther)
	if _, err := otherReg.VerifySettings(ctx, v1Raw, time.Now()); !errors.Is(err, appauth.ErrRefused) {
		t.Fatalf("other registry VerifySettings = %v, want ErrRefused", err)
	}
	unused := w.message(3, "", e2eSendDigest(t))
	if _, err := otherReg.VerifyMessage(ctx, unused, time.Now(), authn.NewMemoryReplayCache()); !errors.Is(err, appauth.ErrRefused) {
		t.Fatalf("other registry VerifyMessage = %v, want ErrRefused", err)
	}
	gwOther := startE2EGateway(t, apigw.Config{
		App:          otherReg,
		DeploymentID: e2eOther,
		AppSigner:    w.signer,
		Replay:       w.replay,
		Keys:         w.keys,
	}, w.js, &w.ing)
	_, err = gwOther.app.CreateThread(ctx, connect.NewRequest(&threadsv1.CreateThreadRequest{Settings: v1Raw}))
	requireRefusal(t, "CreateThread at another deployment", err, connect.CodeUnauthenticated)
	_, err = gwOther.app.UpdateThreadSettings(ctx, connect.NewRequest(&threadsv1.UpdateThreadSettingsRequest{
		Settings: w.app.SignSettings(e2eSettings(4, hr, 5)),
	}))
	requireRefusal(t, "UpdateThreadSettings at another deployment", err, connect.CodeUnauthenticated)
	_, err = gwOther.app.SendMessage(ctx, e2eSend(unused))
	requireRefusal(t, "SendMessage at another deployment", err, connect.CodeUnauthenticated)

	// The refusal there spent nothing: the same token still starts a run at
	// this deployment, which now holds v3 and asks App nothing more.
	w.llm.script(func(int) []string { return e2eText("done") })
	fourth, err := gwB.app.SendMessage(ctx, e2eSend(unused))
	if err != nil {
		t.Fatalf("SendMessage of the token another deployment refused: %v", err)
	}
	if out := w.runOutput(ctx, t, fourth.Msg.GetRunId()); out.StopReason != "final" {
		t.Fatalf("fourth run StopReason = %q, want final", out.StopReason)
	}
	if calls := w.settingsCalls(); calls != 2 {
		t.Fatalf("GetThreadSettings calls = %d, want 2: the stored v3 needs no fetch", calls)
	}
	if got := w.storedVersion(ctx, t); got != 3 {
		t.Fatalf("stored settings version = %d, want 3", got)
	}
}
