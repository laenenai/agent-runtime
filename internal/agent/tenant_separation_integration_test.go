package agent_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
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
	v1connect "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1/agentruntimev1connect"
	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/apigw"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/appfake"
	"github.com/laenenai/agent-runtime/internal/audit"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/authn/authtest"
	"github.com/laenenai/agent-runtime/internal/callerauth/callerauthtest"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/labels"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/sandbox/session"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
	"github.com/laenenai/agent-runtime/internal/tools"
)

func TestThreadKeyOnlyFromTenancyKey(t *testing.T) {
	t.Parallel()
	k := tenancy.KeyFor("https://a", "t1")
	got := agent.ThreadKey(k, "th")
	want := k.String() + "/th"
	if got != want {
		t.Errorf("ThreadKey = %q, want %q", got, want)
	}
	if !strings.HasPrefix(got, "tn_") || !strings.HasSuffix(got, "/th") {
		t.Errorf("ThreadKey = %q, want tn_<hex>/th", got)
	}
	if other := agent.ThreadKey(tenancy.KeyFor("https://b", "t1"), "th"); other == got {
		t.Errorf("ThreadKey for two issuers and the same tenant/thread collided: %q", got)
	}
}

const (
	separateAppIssuer  = "https://app.separate.example"
	separateDeployment = "agent-runtime:test"
	separateTenant     = "t1"
	separateThread     = "thr_same"

	testTenantIssuer = "https://tests.example"
)

// testTenantKey derives the tenant key the agent tests address threads with.
func testTenantKey(tenant string) tenancy.Key { return tenancy.KeyFor(testTenantIssuer, tenant) }

// testThreadKey builds the Thread object key for a test tenant and thread.
func testThreadKey(tenant, thread string) string {
	return agent.ThreadKey(testTenantKey(tenant), thread)
}

// testSandboxID derives the sandbox ID for a test tenant and thread.
func testSandboxID(tenant, thread string) string {
	return session.SandboxID(testTenantKey(tenant), thread)
}

func separateAppRegistry(t *testing.T, app *appfake.App) *appauth.Registry {
	t.Helper()
	doc := fmt.Sprintf("deployment_id: %q\nissuers:\n  - iss: %q\n    name: app\n    jwks_url: %q\n    dev: true\n    capabilities:\n      signals:\n        endpoint: %s/svc\n        audience: signals-aud\n      landing:\n        endpoint: %s/svc\n        audience: landing-aud\n",
		separateDeployment, separateAppIssuer, app.JWKSURL(), separateAppIssuer, separateAppIssuer)
	path := filepath.Join(t.TempDir(), "issuers.yaml")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatalf("write issuer file: %v", err)
	}
	reg, err := appauth.LoadIssuers(path, false)
	if err != nil {
		t.Fatalf("load issuer file: %v", err)
	}
	return reg
}

func separateSettings() appauth.Settings {
	return appauth.Settings{
		Iss:                 separateAppIssuer,
		Aud:                 separateDeployment,
		Thread:              separateThread,
		Tenant:              separateTenant,
		Space:               "sp1",
		Owner:               "own_1",
		IAT:                 time.Now().Unix(),
		Version:             1,
		Ceiling:             labels.Label{Level: "internal"},
		Limits:              appauth.Limits{ModelCalls: 5, Seconds: 60, MaxApprovalsPerRun: 1, MaxRunSeconds: 600},
		ApprovalWaitSeconds: 10,
		ApprovalHoldSeconds: 60,
		ModelPolicy:         appauth.ModelPolicy{AllowedClasses: []string{"MODEL_CLASS_LOCAL"}},
	}
}

func TestSameTenantTwoIssuersSeparateThreads(t *testing.T) {
	if testing.Short() {
		t.Skip("needs Docker for Restate")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	app := appfake.Start(t, appfake.Options{
		Iss:          separateAppIssuer,
		DeploymentID: separateDeployment,
	})
	registry := separateAppRegistry(t, app)

	devIssuer, err := authtest.New()
	if err != nil {
		t.Fatalf("authtest.New: %v", err)
	}
	jwks, err := devIssuer.JWKS()
	if err != nil {
		t.Fatalf("dev issuer JWKS: %v", err)
	}
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwks)
	}))
	t.Cleanup(jwksSrv.Close)

	released := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(released) }) }
	t.Cleanup(release)
	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		select {
		case <-released:
		case <-r.Context().Done():
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		writeSSE(w, text("done")...)
	}))
	t.Cleanup(llmSrv.Close)

	nc, js := testenv.NATS(t)
	keys := testenv.Keys(t)
	w := &agent.RunWorkflow{
		Issuers:      anyIssuer{},
		LLM:          llm.NewOpenAICompatible(llmSrv.URL, "test-key", nil),
		Model:        "test-model",
		Models:       []string{"test-model"},
		ModelClasses: map[string]string{"test-model": agent.ModelClassLocal},
		MaxSteps:     5,
		Registry:     tools.NewRegistry(),
		Pub:          events.NewPublisher(js),
		Audit:        js,
		Keys:         keys,
	}
	ing := testenv.RestateEndpoint(t,
		restate.Reflect(w),
		restate.Reflect(&agent.ThreadObject{}),
		restate.Reflect(&agent.ThreadGate{Callers: callerauthtest.Verifier()}),
		restate.Reflect(&agent.ThreadIndexObject{}),
		restate.Reflect(&session.Object{NC: nc, JS: js, Keys: keys}),
		sandboxGate(),
	)

	srv := httptest.NewServer(apigw.New(apigw.Config{
		DevAuth:      true,
		JWKSURL:      jwksSrv.URL,
		Issuer:       authtest.DefaultIssuer,
		Replay:       authn.NewMemoryReplayCache(),
		App:          registry,
		DeploymentID: separateDeployment,
		Keys:         keys,
	}, js, &ing))
	t.Cleanup(srv.Close)
	hc := srv.Client()
	appClient := threadsv1connect.NewThreadServiceClient(hc, srv.URL)
	devClient := v1connect.NewThreadServiceClient(hc, srv.URL)

	settings := separateSettings()
	rawSettings := app.SignSettings(settings)
	if _, err := appClient.CreateThread(ctx, connect.NewRequest(&threadsv1.CreateThreadRequest{
		Settings: rawSettings,
	})); err != nil {
		t.Fatalf("CreateThread: %v", err)
	}

	appMessage := []*v1.Message{{Id: "m1", Role: "user", Content: "from app"}}
	messagesDigest, err := appauth.MessagesDigest([]appauth.DigestMessage{{
		ID:         appMessage[0].GetId(),
		Role:       appMessage[0].GetRole(),
		Content:    appMessage[0].GetContent(),
		ToolCalls:  []appauth.DigestToolCall{},
		ToolCallID: appMessage[0].GetToolCallId(),
		Label:      appMessage[0].GetLabel(),
	}})
	if err != nil {
		t.Fatalf("MessagesDigest: %v", err)
	}
	now := time.Now()
	rawMessage := app.SignMessage(appauth.MessageToken{
		Iss:             separateAppIssuer,
		Sub:             "user_1",
		Tenant:          separateTenant,
		Thread:          separateThread,
		SettingsVersion: 1,
		Messages:        messagesDigest,
		JTI:             fmt.Sprintf("jti_sep_%d", now.UnixNano()),
		IAT:             now.Unix(),
		EXP:             now.Unix() + 900,
	})
	appReq := connect.NewRequest(&v1.SendMessageRequest{
		ThreadId: separateThread,
		Messages: appMessage,
	})
	appReq.Header().Set("Authorization", "Bearer "+rawMessage)
	appSent, err := devClient.SendMessage(ctx, appReq)
	if err != nil {
		t.Fatalf("App SendMessage: %v", err)
	}

	rawRunToken, err := devIssuer.Mint(authn.RunClaims{
		Subject: "u1",
		Tenant:  separateTenant,
		Space:   "sp1",
		Thread:  separateThread,
		Label:   "internal",
		Roles:   []string{"member"},
	}, authtest.Options{})
	if err != nil {
		t.Fatalf("mint run token: %v", err)
	}
	devReq := connect.NewRequest(&v1.SendMessageRequest{
		ThreadId: separateThread,
		Messages: []*v1.Message{{Id: "m1", Role: "user", Content: "from dev"}},
	})
	devReq.Header().Set("Authorization", "Bearer "+rawRunToken)
	devSent, err := devClient.SendMessage(ctx, devReq)
	if err != nil {
		t.Fatalf("dev SendMessage: %v", err)
	}
	if appSent.Msg.GetRunId() == devSent.Msg.GetRunId() {
		t.Fatalf("both issuers got the same run id %q", appSent.Msg.GetRunId())
	}

	release()
	var appOut, devOut agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, &ing, appSent.Msg.GetRunId(), &appOut); err != nil {
		t.Fatalf("App run output: %v", err)
	}
	if err := waitWorkflowOutput(ctx, t, &ing, devSent.Msg.GetRunId(), &devOut); err != nil {
		t.Fatalf("dev run output: %v", err)
	}
	if appOut.Final != "done" || devOut.Final != "done" {
		t.Fatalf("run finals = (app %q, dev %q), want both done", appOut.Final, devOut.Final)
	}

	appTenantKey := tenancy.KeyFor(separateAppIssuer, separateTenant)
	devTenantKey := tenancy.KeyFor(authtest.DefaultIssuer, separateTenant)
	appInternal := appauth.InternalThreadID(separateAppIssuer, separateThread)
	appKey := agent.ThreadKey(appTenantKey, appInternal)
	devKey := agent.ThreadKey(devTenantKey, separateThread)
	if appKey == devKey {
		t.Fatalf("the two issuers share a Thread key %q", appKey)
	}
	if got := session.SandboxID(appTenantKey, appInternal); got == "" {
		t.Error("App SandboxID is empty")
	} else if other := session.SandboxID(devTenantKey, separateThread); other == "" || other == got {
		t.Errorf("SandboxIDs did not separate: app %q dev %q", got, other)
	}

	// Each run's events and audit record carry its own issuer's tenant key,
	// land on that key's audit subject, and never name the raw tenant.
	for _, run := range []struct {
		id  string
		key tenancy.Key
	}{
		{id: appSent.Msg.GetRunId(), key: appTenantKey},
		{id: devSent.Msg.GetRunId(), key: devTenantKey},
	} {
		requireRunEventsKeyed(ctx, t, js, run.id, run.key)
		rec, raw := waitAuditRecord(ctx, t, js, run.key, run.id)
		if rec.TenantKey != run.key {
			t.Errorf("run %s audit tenant key = %q, want %q", run.id, rec.TenantKey, run.key)
		}
		requireNoRawTenant(t, "audit record of "+run.id, raw)
	}
	if audit.Subject(appTenantKey) == audit.Subject(devTenantKey) {
		t.Fatalf("both issuers share audit subject %q", audit.Subject(appTenantKey))
	}

	seenThreadKeys := map[string]bool{}
	for _, row := range testenv.RestateQuery(t, ing,
		"select service_key from state where service_name = 'Thread'") {
		if key, ok := row["service_key"].(string); ok {
			seenThreadKeys[key] = true
		}
	}
	if !seenThreadKeys[appKey] || !seenThreadKeys[devKey] {
		t.Fatalf("Restate Thread keys = %v, want both %q and %q", seenThreadKeys, appKey, devKey)
	}
}

// requireRunEventsKeyed proves every stored event of runID carries key and
// none names the raw tenant.
func requireRunEventsKeyed(ctx context.Context, t *testing.T, js jetstream.JetStream, runID string, key tenancy.Key) {
	t.Helper()
	stream, err := js.Stream(ctx, natsx.StreamRunEvents)
	if err != nil {
		t.Fatalf("Stream %s: %v", natsx.StreamRunEvents, err)
	}
	info, err := stream.Info(ctx)
	if err != nil {
		t.Fatalf("run events stream info: %v", err)
	}
	found := 0
	for seq := uint64(1); seq <= info.State.LastSeq; seq++ {
		msg, err := stream.GetMsg(ctx, seq)
		if err != nil || msg.Subject != events.Subject(runID) {
			continue
		}
		found++
		var e events.Event
		if err := json.Unmarshal(msg.Data, &e); err != nil {
			t.Fatalf("decode event of %s: %v", runID, err)
		}
		if e.TenantKey != key {
			t.Errorf("event %s of %s tenant key = %q, want %q", e.Type, runID, e.TenantKey, key)
		}
		requireNoRawTenant(t, "event of "+runID, string(msg.Data))
	}
	if found == 0 {
		t.Fatalf("run %s has no stored events", runID)
	}
}

// requireNoRawTenant fails if a stored record has a "tenant" field or the raw
// tenant id as a JSON string.
func requireNoRawTenant(t *testing.T, what, raw string) {
	t.Helper()
	if strings.Contains(raw, `"tenant"`) || strings.Contains(raw, `"`+separateTenant+`"`) {
		t.Errorf("%s carries the raw tenant: %s", what, raw)
	}
}
