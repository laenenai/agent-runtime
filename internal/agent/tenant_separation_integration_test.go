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
	"github.com/laenenai/agent-runtime/internal/audit"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/authn/authtest"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/kinauth"
	"github.com/laenenai/agent-runtime/internal/kinfake"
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
	separateKinIssuer  = "https://kin.separate.example"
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

func separateKinRegistry(t *testing.T, kin *kinfake.Kin) *kinauth.Registry {
	t.Helper()
	doc := fmt.Sprintf("deployment_id: %q\nissuers:\n  - iss: %q\n    jwks_url: %q\n    typs: [kin-thread-settings+jwt, kin-message+jwt, kin-approval+jwt, kin-control+jwt]\n    dev: true\n",
		separateDeployment, separateKinIssuer, kin.JWKSURL())
	path := filepath.Join(t.TempDir(), "kin-issuers.yaml")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatalf("write issuer file: %v", err)
	}
	reg, err := kinauth.LoadIssuers(path, false)
	if err != nil {
		t.Fatalf("load issuer file: %v", err)
	}
	return reg
}

func separateSettings() kinauth.Settings {
	return kinauth.Settings{
		Iss:                 separateKinIssuer,
		Aud:                 separateDeployment,
		Thread:              separateThread,
		Tenant:              separateTenant,
		Space:               "sp1",
		Owner:               "own_1",
		IAT:                 time.Now().Unix(),
		Version:             1,
		Ceiling:             labels.Label{Level: "internal"},
		Limits:              kinauth.Limits{ModelCalls: 5, Seconds: 60, MaxApprovalsPerRun: 1, MaxRunSeconds: 600},
		ApprovalWaitSeconds: 10,
		ApprovalHoldSeconds: 60,
		ModelPolicy:         kinauth.ModelPolicy{AllowedClasses: []string{"MODEL_CLASS_LOCAL"}},
	}
}

func TestSameTenantTwoIssuersSeparateThreads(t *testing.T) {
	if testing.Short() {
		t.Skip("needs Docker for Restate")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	kin := kinfake.Start(t, kinfake.Options{
		Iss:          separateKinIssuer,
		DeploymentID: separateDeployment,
	})
	registry := separateKinRegistry(t, kin)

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
		restate.Reflect(&agent.ThreadIndexObject{}),
		restate.Reflect(&session.Object{NC: nc, JS: js, Keys: keys}),
	)

	srv := httptest.NewServer(apigw.New(apigw.Config{
		DevAuth:      true,
		JWKSURL:      jwksSrv.URL,
		Issuer:       authtest.DefaultIssuer,
		Replay:       authn.NewMemoryReplayCache(),
		Kin:          registry,
		DeploymentID: separateDeployment,
		Keys:         keys,
	}, js, &ing))
	t.Cleanup(srv.Close)
	hc := srv.Client()
	kinClient := threadsv1connect.NewThreadServiceClient(hc, srv.URL)
	devClient := v1connect.NewThreadServiceClient(hc, srv.URL)

	settings := separateSettings()
	rawSettings := kin.SignSettings(settings)
	if _, err := kinClient.CreateThread(ctx, connect.NewRequest(&threadsv1.CreateThreadRequest{
		Settings: rawSettings,
	})); err != nil {
		t.Fatalf("CreateThread: %v", err)
	}

	now := time.Now()
	rawMessage := kin.SignMessage(kinauth.MessageToken{
		Iss:             separateKinIssuer,
		Sub:             "user_1",
		Tenant:          separateTenant,
		Thread:          separateThread,
		SettingsVersion: 1,
		JTI:             fmt.Sprintf("jti_sep_%d", now.UnixNano()),
		IAT:             now.Unix(),
		EXP:             now.Unix() + 900,
	})
	kinReq := connect.NewRequest(&v1.SendMessageRequest{
		ThreadId: separateThread,
		Messages: []*v1.Message{{Id: "m1", Role: "user", Content: "from kin"}},
	})
	kinReq.Header().Set("Authorization", "Bearer "+rawMessage)
	kinSent, err := devClient.SendMessage(ctx, kinReq)
	if err != nil {
		t.Fatalf("Kin SendMessage: %v", err)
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
	if kinSent.Msg.GetRunId() == devSent.Msg.GetRunId() {
		t.Fatalf("both issuers got the same run id %q", kinSent.Msg.GetRunId())
	}

	release()
	var kinOut, devOut agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, &ing, kinSent.Msg.GetRunId(), &kinOut); err != nil {
		t.Fatalf("Kin run output: %v", err)
	}
	if err := waitWorkflowOutput(ctx, t, &ing, devSent.Msg.GetRunId(), &devOut); err != nil {
		t.Fatalf("dev run output: %v", err)
	}
	if kinOut.Final != "done" || devOut.Final != "done" {
		t.Fatalf("run finals = (kin %q, dev %q), want both done", kinOut.Final, devOut.Final)
	}

	kinTenantKey := tenancy.KeyFor(separateKinIssuer, separateTenant)
	devTenantKey := tenancy.KeyFor(authtest.DefaultIssuer, separateTenant)
	kinInternal := kinauth.InternalThreadID(separateKinIssuer, separateThread)
	kinKey := agent.ThreadKey(kinTenantKey, kinInternal)
	devKey := agent.ThreadKey(devTenantKey, separateThread)
	if kinKey == devKey {
		t.Fatalf("the two issuers share a Thread key %q", kinKey)
	}
	if got := session.SandboxID(kinTenantKey, kinInternal); got == "" {
		t.Error("Kin SandboxID is empty")
	} else if other := session.SandboxID(devTenantKey, separateThread); other == "" || other == got {
		t.Errorf("SandboxIDs did not separate: kin %q dev %q", got, other)
	}

	// Each run's events and audit record carry its own issuer's tenant key,
	// land on that key's audit subject, and never name the raw tenant.
	for _, run := range []struct {
		id  string
		key tenancy.Key
	}{
		{id: kinSent.Msg.GetRunId(), key: kinTenantKey},
		{id: devSent.Msg.GetRunId(), key: devTenantKey},
	} {
		requireRunEventsKeyed(ctx, t, js, run.id, run.key)
		rec, raw := waitAuditRecord(ctx, t, js, run.key, run.id)
		if rec.TenantKey != run.key {
			t.Errorf("run %s audit tenant key = %q, want %q", run.id, rec.TenantKey, run.key)
		}
		requireNoRawTenant(t, "audit record of "+run.id, raw)
	}
	if audit.Subject(kinTenantKey) == audit.Subject(devTenantKey) {
		t.Fatalf("both issuers share audit subject %q", audit.Subject(kinTenantKey))
	}

	seenThreadKeys := map[string]bool{}
	for _, row := range testenv.RestateQuery(t, ing,
		"select service_key from state where service_name = 'Thread'") {
		if key, ok := row["service_key"].(string); ok {
			seenThreadKeys[key] = true
		}
	}
	if !seenThreadKeys[kinKey] || !seenThreadKeys[devKey] {
		t.Fatalf("Restate Thread keys = %v, want both %q and %q", seenThreadKeys, kinKey, devKey)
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
