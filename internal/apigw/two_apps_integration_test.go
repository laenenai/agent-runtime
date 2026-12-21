package apigw_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/nats-io/nats.go/jetstream"
	restate "github.com/restatedev/sdk-go"

	threadsv1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/threads/v1"
	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/apigw"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/appfake"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/callerauth/callerauthtest"
	"github.com/laenenai/agent-runtime/internal/controls"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/keyring"
	"github.com/laenenai/agent-runtime/internal/labels"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
	"github.com/laenenai/agent-runtime/internal/toolauth"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// The two-app proof runs two apps on one deployment with the same raw tenant:
// app A is a dev issuer with no capabilities and sends history itself; app B has
// every capability and is reachable through its configured endpoints.
const (
	twoAppsIssA        = "https://app-a.twoapps.example"
	twoAppsIssB        = "https://app-b.twoapps.example"
	twoAppsDeployment  = "agent-runtime:twoapps"
	twoAppsTenant      = "org_01JTWOAPPS00000000000000001"
	twoAppsSpace       = "spc_01JTWOAPPS00000000000000001"
	twoAppsOwner       = "idn_01JTWOAPPS00000000000000001"
	twoAppsPerson      = "idn_01JTWOAPPS00000000000000002"
	twoAppsThread      = "thr_01JTWOAPPS00000000000000001"
	twoAppsModel       = "test-model"
	twoAppsRunDeadline = 2 * time.Minute
)

var twoAppsAllCaps = []appauth.Capability{
	appauth.CapContext,
	appauth.CapSkills,
	appauth.CapMemory,
	appauth.CapLanding,
	appauth.CapSignals,
	appauth.CapConnections,
	appauth.CapJobs,
	appauth.CapFiles,
	appauth.CapRestore,
}

// twoAppsWorld is the whole in-process stack with app A and app B on one
// deployment. The runtime signer is shared, as one deployment has one.
type twoAppsWorld struct {
	appA      *appfake.App
	appB      *appfake.App
	signer    *toolauth.Signer
	registry  *appauth.Registry
	llm       *e2eLLM
	ing       restatex.Ingress
	js        jetstream.JetStream
	keys      keyring.KeyManager
	replay    authn.ReplayCache
	skillsDir string
	jtis      int
}

func startTwoAppsWorld(t *testing.T) *twoAppsWorld {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate runtime key: %v", err)
	}
	signer := toolauth.NewSigner(priv, "runtime-two-apps")
	runtimeJWKS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(signer.JWKS())
	}))
	t.Cleanup(runtimeJWKS.Close)

	appA := appfake.Start(t, appfake.Options{
		Iss:            twoAppsIssA,
		DeploymentID:   twoAppsDeployment,
		RuntimeJWKSURL: runtimeJWKS.URL,
	})
	appB := appfake.Start(t, appfake.Options{
		Iss:            twoAppsIssB,
		DeploymentID:   twoAppsDeployment,
		RuntimeJWKSURL: runtimeJWKS.URL,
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
		Issuers:      anyIssuer{},
		LLM:          llm.NewOpenAICompatible(llmSrv.URL, "test-key", nil),
		Model:        twoAppsModel,
		Models:       []string{twoAppsModel},
		ModelClasses: map[string]string{twoAppsModel: agent.ModelClassLocal},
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
		runGate(),
	)

	skillsDir := filepath.Join(t.TempDir(), "skills")
	if err := os.MkdirAll(skillsDir, 0o700); err != nil {
		t.Fatalf("create local skills dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(skillsDir, "SKILL.md"), []byte("# local skill\n"), 0o600); err != nil {
		t.Fatalf("write local skill: %v", err)
	}

	return &twoAppsWorld{
		appA:      appA,
		appB:      appB,
		signer:    signer,
		registry:  twoAppsRegistry(t, appA, appB, skillsDir),
		llm:       model,
		ing:       ing,
		js:        js,
		keys:      keys,
		replay:    replay,
		skillsDir: skillsDir,
	}
}

// twoAppsRegistry loads one deployment's registry with two issuer entries: app A
// is a dev entry with no capabilities and a local skills directory; app B is a
// dev entry with every capability pointing at app B's endpoint and audience.
func twoAppsRegistry(t *testing.T, appA, appB *appfake.App, skillsDir string) *appauth.Registry {
	t.Helper()
	bEntry := appB.RegistryEntry()
	var doc strings.Builder
	fmt.Fprintf(&doc, "deployment_id: %q\nissuers:\n", twoAppsDeployment)
	fmt.Fprintf(&doc, "  - iss: %q\n    name: app-a\n    jwks_url: %q\n    dev: true\n    skills_dir: %q\n",
		twoAppsIssA, appA.JWKSURL(), skillsDir)
	fmt.Fprintf(&doc, "  - iss: %q\n    name: app-b\n    jwks_url: %q\n    dev: true\n    capabilities:\n",
		twoAppsIssB, appB.JWKSURL())
	for _, c := range twoAppsAllCaps {
		ep := bEntry.Capabilities[c]
		fmt.Fprintf(&doc, "      %s:\n        endpoint: %q\n        audience: %q\n", c, ep.URL, ep.Audience)
	}

	path := filepath.Join(t.TempDir(), "issuers.yaml")
	if err := os.WriteFile(path, []byte(doc.String()), 0o600); err != nil {
		t.Fatalf("write issuer file: %v", err)
	}
	reg, err := appauth.LoadIssuers(path, false)
	if err != nil {
		t.Fatalf("load issuers: %v", err)
	}
	return reg
}

// gateway starts one apigw instance of the two-app deployment.
func (w *twoAppsWorld) gateway(t *testing.T) e2eGateway {
	t.Helper()
	return startE2EGateway(t, apigw.Config{
		App:          w.registry,
		DeploymentID: twoAppsDeployment,
		AppSigner:    w.signer,
		Replay:       w.replay,
		Keys:         w.keys,
	}, w.js, &w.ing)
}

// twoAppsSettings builds one version of a thread's settings for one app.
func twoAppsSettings(iss, thread, tenant string, version uint64, modelCalls, hold uint32) appauth.Settings {
	return appauth.Settings{
		Iss:     iss,
		Aud:     twoAppsDeployment,
		Thread:  thread,
		Tenant:  tenant,
		Space:   twoAppsSpace,
		Owner:   twoAppsOwner,
		IAT:     time.Now().Unix(),
		Version: version,
		Ceiling: labels.Label{Level: "internal"},
		Limits: appauth.Limits{
			ModelCalls:         modelCalls,
			Seconds:            60,
			MaxApprovalsPerRun: 1,
			MaxRunSeconds:      600,
		},
		ApprovalWaitSeconds: 10,
		ApprovalHoldSeconds: hold,
		ModelPolicy:         appauth.ModelPolicy{AllowedClasses: []string{"MODEL_CLASS_LOCAL"}},
	}
}

// message signs a fresh message token for one app's thread carrying messagesDigest.
func (w *twoAppsWorld) message(app *appfake.App, iss, thread, tenant, sub string, version uint64, inputs, messagesDigest string) string {
	w.jtis++
	now := time.Now()
	return app.SignMessage(appauth.MessageToken{
		Iss:             iss,
		Sub:             sub,
		Tenant:          tenant,
		Thread:          thread,
		SettingsVersion: version,
		Inputs:          inputs,
		Messages:        messagesDigest,
		JTI:             fmt.Sprintf("jti_two_apps_%d_%d", now.UnixNano(), w.jtis),
		IAT:             now.Unix(),
		EXP:             now.Unix() + 900,
	})
}

// storedVersion reads the thread's newest verified settings version for one app.
func (w *twoAppsWorld) storedVersion(ctx context.Context, t *testing.T, iss string) uint64 {
	t.Helper()
	key := agent.ThreadKey(tenancy.KeyFor(iss, twoAppsTenant), appauth.InternalThreadID(iss, twoAppsThread))
	var got appauth.Settings
	if err := w.ing.Call(ctx, "Thread", key, "Settings", nil, &got); err != nil {
		t.Fatalf("Settings(%s): %v", iss, err)
	}
	return got.Version
}

// runOutput waits for the run's workflow output.
func (w *twoAppsWorld) runOutput(ctx context.Context, t *testing.T, runID string) agent.RunOutput {
	t.Helper()
	deadline := time.Now().Add(twoAppsRunDeadline)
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
			(httpErr.Status == http.StatusNotFound && strings.Contains(httpErr.Debug(), "invocation not found"))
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

// TestTwoAppsEndToEnd proves two apps share one deployment and one raw tenant
// without sharing threads, runs or callbacks: app A is a dev issuer with no
// capabilities and sends history itself; app B has every capability and its
// runtime calls reach only app B's configured endpoints and audiences.
func TestTwoAppsEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("the two-app end-to-end test needs Docker for Restate")
	}
	w := startTwoAppsWorld(t)
	gw := w.gateway(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	// 1. Registry: app A has no capabilities and a local skills dir; app B has
	// every capability on its own endpoint and audience. The two issuer entries
	// derive separate thread keys for the same raw tenant and thread id.
	aIssuer, ok := w.registry.Lookup(twoAppsIssA)
	if !ok {
		t.Fatalf("registry lacks app A (%s)", twoAppsIssA)
	}
	if len(aIssuer.Capabilities) != 0 || aIssuer.Has(appauth.CapContext) {
		t.Fatalf("app A capabilities = %v, want none", aIssuer.Capabilities)
	}
	if aIssuer.SkillsDir != w.skillsDir {
		t.Fatalf("app A skills_dir = %q, want %q", aIssuer.SkillsDir, w.skillsDir)
	}
	bIssuer, ok := w.registry.Lookup(twoAppsIssB)
	if !ok {
		t.Fatalf("registry lacks app B (%s)", twoAppsIssB)
	}
	bConfigured := w.appB.RegistryEntry().Capabilities
	for _, c := range twoAppsAllCaps {
		got, ok := bIssuer.Endpoint(c)
		want := bConfigured[c]
		if !ok || got != want {
			t.Fatalf("app B endpoint for %s = (%+v, %v), want %+v", c, got, ok, want)
		}
	}
	keyA := agent.ThreadKey(tenancy.KeyFor(twoAppsIssA, twoAppsTenant), appauth.InternalThreadID(twoAppsIssA, twoAppsThread))
	keyB := agent.ThreadKey(tenancy.KeyFor(twoAppsIssB, twoAppsTenant), appauth.InternalThreadID(twoAppsIssB, twoAppsThread))
	if keyA == keyB {
		t.Fatalf("two apps with the same tenant and thread share key %q", keyA)
	}

	// 2. Both apps create the same raw thread id under the same raw tenant.
	// App A has no capabilities, so approval_hold_seconds must be 0.
	aV1 := twoAppsSettings(twoAppsIssA, twoAppsThread, twoAppsTenant, 1, 5, 0)
	aV1Raw := w.appA.SignSettings(aV1)
	w.appA.SetSettings(twoAppsThread, aV1Raw)
	createdA, err := gw.app.CreateThread(ctx, connect.NewRequest(&threadsv1.CreateThreadRequest{Settings: aV1Raw}))
	if err != nil {
		t.Fatalf("CreateThread for app A: %v", err)
	}
	if createdA.Msg.GetThreadId() != twoAppsThread || createdA.Msg.GetSettingsVersion() != 1 {
		t.Fatalf("app A CreateThread answered thread %q version %d, want %q version 1",
			createdA.Msg.GetThreadId(), createdA.Msg.GetSettingsVersion(), twoAppsThread)
	}
	if grants := createdA.Msg.GetCapabilities(); len(grants) != 0 {
		t.Fatalf("app A CreateThreadResponse capabilities = %+v, want none", grants)
	}

	bV1 := twoAppsSettings(twoAppsIssB, twoAppsThread, twoAppsTenant, 1, 5, 600)
	bV1Raw := w.appB.SignSettings(bV1)
	w.appB.SetSettings(twoAppsThread, bV1Raw)
	createdB, err := gw.app.CreateThread(ctx, connect.NewRequest(&threadsv1.CreateThreadRequest{Settings: bV1Raw}))
	if err != nil {
		t.Fatalf("CreateThread for app B: %v", err)
	}
	if createdB.Msg.GetThreadId() != twoAppsThread || createdB.Msg.GetSettingsVersion() != 1 {
		t.Fatalf("app B CreateThread answered thread %q version %d, want %q version 1",
			createdB.Msg.GetThreadId(), createdB.Msg.GetSettingsVersion(), twoAppsThread)
	}
	gotB := make(map[string]*threadsv1.CapabilityGrant, len(createdB.Msg.GetCapabilities()))
	for _, g := range createdB.Msg.GetCapabilities() {
		if _, dup := gotB[g.GetName()]; dup {
			t.Fatalf("app B CreateThreadResponse repeats capability %q", g.GetName())
		}
		gotB[g.GetName()] = g
	}
	if len(gotB) != len(twoAppsAllCaps) {
		t.Fatalf("app B CreateThreadResponse capabilities = %d, want %d", len(gotB), len(twoAppsAllCaps))
	}
	for _, c := range twoAppsAllCaps {
		g := gotB[string(c)]
		want := bConfigured[c]
		if g == nil || g.GetEndpoint() != want.URL || g.GetAudience() != want.Audience {
			t.Fatalf("app B CreateThreadResponse capability %s = %+v, want endpoint %q audience %q",
				c, g, want.URL, want.Audience)
		}
	}

	// 3. App A sends history in the request with its matching digest, and gets
	// its own run.
	aMessages := []*v1.Message{
		{Id: "a1", Role: "user", Content: "earlier turn"},
		{Id: "a2", Role: "user", Content: "summarise this"},
	}
	aHistory := messagesDigestOf(t, aMessages)
	w.llm.script(func(int) []string { return e2eText("A done") })
	sentA, err := gw.app.SendMessage(ctx, appThreadRequest(
		w.message(w.appA, twoAppsIssA, twoAppsThread, twoAppsTenant, twoAppsPerson, 1, "", aHistory),
		&threadsv1.SendMessageRequest{ThreadId: twoAppsThread, Messages: aMessages},
	))
	if err != nil {
		t.Fatalf("app A SendMessage: %v", err)
	}
	runA := sentA.Msg.GetRunId()
	if out := w.runOutput(ctx, t, runA); out.Final != "A done" {
		t.Fatalf("app A run final = %q, want %q", out.Final, "A done")
	}

	// 4. App A without context must send a history claim, and with no
	// capabilities never triggers a callback: a message without history or naming
	// a newer settings version is refused rather than calling app A's endpoint.
	_, err = gw.app.SendMessage(ctx, appThreadRequest(
		w.message(w.appA, twoAppsIssA, twoAppsThread, twoAppsTenant, twoAppsPerson, 1, "", ""),
		&threadsv1.SendMessageRequest{ThreadId: twoAppsThread, Messages: aMessages},
	))
	if code := connect.CodeOf(err); code != connect.CodeUnauthenticated {
		t.Fatalf("app A message without a messages digest code = %v, want Unauthenticated (err: %v)", code, err)
	}
	aV2 := twoAppsSettings(twoAppsIssA, twoAppsThread, twoAppsTenant, 2, 5, 0)
	w.appA.SetSettings(twoAppsThread, w.appA.SignSettings(aV2))
	_, err = gw.app.SendMessage(ctx, appThreadRequest(
		w.message(w.appA, twoAppsIssA, twoAppsThread, twoAppsTenant, twoAppsPerson, 2, "", aHistory),
		&threadsv1.SendMessageRequest{ThreadId: twoAppsThread, Messages: aMessages},
	))
	if code := connect.CodeOf(err); code != connect.CodeUnauthenticated {
		t.Fatalf("app A newer settings code = %v, want Unauthenticated (err: %v)", code, err)
	}
	if calls := w.appA.Calls(); len(calls) != 0 {
		t.Fatalf("app A calls = %+v, want none with no capabilities", calls)
	}

	// 5. App B sends a message under its settings and gets its own run.
	bMessage := &threadsv1.SendMessageRequest{
		ThreadId: twoAppsThread,
		Messages: []*v1.Message{{Id: "b1", Role: "user", Content: "hello"}},
	}
	w.llm.script(func(int) []string { return e2eText("B done") })
	sentB, err := gw.app.SendMessage(ctx, appThreadRequest(
		w.message(w.appB, twoAppsIssB, twoAppsThread, twoAppsTenant, twoAppsPerson, 1, "", messagesDigestOf(t, bMessage.GetMessages())),
		bMessage,
	))
	if err != nil {
		t.Fatalf("app B SendMessage: %v", err)
	}
	runB := sentB.Msg.GetRunId()
	if out := w.runOutput(ctx, t, runB); out.Final != "B done" {
		t.Fatalf("app B run final = %q, want %q", out.Final, "B done")
	}

	// 6. App B's runtime call (the newer settings fetch) goes only to app B's
	// configured endpoint with its configured audience: the fake verifies the
	// call token and records it, while app A receives no callback.
	bV2 := twoAppsSettings(twoAppsIssB, twoAppsThread, twoAppsTenant, 2, 5, 600)
	w.appB.SetSettings(twoAppsThread, w.appB.SignSettings(bV2))
	w.llm.script(func(int) []string { return e2eText("B again") })
	bAgain := &threadsv1.SendMessageRequest{
		ThreadId: twoAppsThread,
		Messages: []*v1.Message{{Id: "b2", Role: "user", Content: "again"}},
	}
	sentB2, err := gw.app.SendMessage(ctx, appThreadRequest(
		w.message(w.appB, twoAppsIssB, twoAppsThread, twoAppsTenant, twoAppsPerson, 2, "", messagesDigestOf(t, bAgain.GetMessages())),
		bAgain,
	))
	if err != nil {
		t.Fatalf("app B SendMessage naming newer settings: %v", err)
	}
	runB2 := sentB2.Msg.GetRunId()
	if out := w.runOutput(ctx, t, runB2); out.Final != "B again" {
		t.Fatalf("app B newer-settings run final = %q, want %q", out.Final, "B again")
	}
	bCalls := w.appB.Calls()
	if len(bCalls) != 1 || bCalls[0].Method != "GetThreadSettings" || bCalls[0].Scope != "threads.settings" {
		t.Fatalf("app B calls = %+v, want one GetThreadSettings with scope threads.settings", bCalls)
	}
	if calls := w.appA.Calls(); len(calls) != 0 {
		t.Fatalf("app A calls = %+v, want none after its refused newer settings", calls)
	}

	// 7. Neither app sees the other's thread or run: the stored settings and
	// run ids stay separate under the shared raw tenant and thread id.
	if runA == runB || runA == runB2 || runB == runB2 {
		t.Fatalf("run ids are not distinct: A=%q B=%q B2=%q", runA, runB, runB2)
	}
	if got := w.storedVersion(ctx, t, twoAppsIssA); got != 1 {
		t.Fatalf("app A stored settings version = %d, want its own v1", got)
	}
	if got := w.storedVersion(ctx, t, twoAppsIssB); got != 2 {
		t.Fatalf("app B stored settings version = %d, want its own v2", got)
	}
}
