package apigw_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/nats-io/nats.go/jetstream"

	opsv1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/ops/v1"
	opsv1connect "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/ops/v1/opsv1connect"
	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	agentruntimev1connect "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1/agentruntimev1connect"
	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/apigw"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/authn/authtest"
	"github.com/laenenai/agent-runtime/internal/controls"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// The ops switch tests run the e2e world's runs under one legacy dev tenant.
// The switches they set over ops.v1 are global, so they apply to that tenant.
const (
	opsTenant = "t1"
	opsThread = "s1"
	// opsSwitchReason is the operator's reason for the test's stop. The run
	// must show it to the model verbatim, so it doubles as the marker that the
	// switch — not anything else — refused the tool.
	opsSwitchReason = "ops switch incident"
)

// opsGateway is one gateway of the e2e world with the ops service mounted and
// the unpinned development operator configured: a loopback caller with no
// certificate is that operator (design D10's development rule).
type opsGateway struct {
	ops     opsv1connect.SwitchServiceClient
	threads agentruntimev1connect.ThreadServiceClient
}

// startOpsGateway starts the e2e world's gateway with the development operator
// configured, so the ops service answers a loopback caller with no certificate.
func startOpsGateway(t *testing.T, w *e2eWorld) opsGateway {
	t.Helper()
	srv := httptest.NewServer(apigw.New(apigw.Config{
		DevAuth:      true,
		JWKSURL:      w.devJWKSURL,
		Issuer:       authtest.DefaultIssuer,
		App:          w.registry,
		DeploymentID: e2eDeployment,
		AppSigner:    w.signer,
		Replay:       w.replay,
		Keys:         w.keys,
		Operators:    []apigw.Operator{{Name: "dev-operator", PlatformAdmin: true}},
	}, w.js, &w.ing))
	t.Cleanup(srv.Close)
	hc := srv.Client()
	return opsGateway{
		ops:     opsv1connect.NewSwitchServiceClient(hc, srv.URL),
		threads: agentruntimev1connect.NewThreadServiceClient(hc, srv.URL),
	}
}

// opsRun sends one user turn through the legacy run-token path and waits for
// the run's output: its messages are what the model saw, which is where a
// switch's refusal surfaces.
func (g opsGateway) run(ctx context.Context, t *testing.T, w *e2eWorld, content string) agent.RunOutput {
	t.Helper()
	sent, err := g.threads.SendMessage(ctx, withBearer(connect.NewRequest(&v1.SendMessageRequest{
		ThreadId: opsThread,
		Messages: []*v1.Message{{Id: "m1", Role: "user", Content: content}},
	}), w.opsDevToken(t)))
	if err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	return w.runOutput(ctx, t, sent.Msg.GetRunId())
}

// opsDevToken mints a fresh legacy run token for the ops switch test's tenant.
func (w *e2eWorld) opsDevToken(t *testing.T) string {
	t.Helper()
	w.jtis++
	now := time.Now()
	raw, err := w.devIssuer.Mint(authn.RunClaims{
		Issuer:    authtest.DefaultIssuer,
		Subject:   "ops_user",
		Tenant:    opsTenant,
		Space:     e2eSpace,
		Thread:    opsThread,
		Label:     "internal",
		Roles:     []string{"member"},
		IssuedAt:  now,
		ExpiresAt: now.Add(15 * time.Minute),
		JTI:       fmt.Sprintf("jti_ops_%d_%d", now.UnixNano(), w.jtis),
	}, authtest.Options{})
	if err != nil {
		t.Fatalf("mint the dev run token: %v", err)
	}
	return raw
}

// waitOpsTool blocks until the controls watcher reports the named tool's global
// switch as stopped (or gone). The run's switch decisions read this watcher, so
// the test must wait for it, not for the KV write.
func waitOpsTool(ctx context.Context, t *testing.T, w *e2eWorld, name string, stopped bool) {
	t.Helper()
	tk := tenancy.KeyFor(authtest.DefaultIssuer, opsTenant)
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, isStopped := w.ctl.Snapshot().Stopped(controls.KindTool, name, tk, time.Now().UTC()); isStopped == stopped {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the controls watcher never reported %q stopped=%v", name, stopped)
		}
		select {
		case <-ctx.Done():
			t.Fatalf("waiting for the controls watcher: %v", ctx.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// runSaw reports whether any message the model saw carries want.
func runSaw(messages []llm.Message, want string) bool {
	for _, m := range messages {
		if strings.Contains(m.Content, want) {
			return true
		}
	}
	return false
}

// TestOpsSwitchServiceStopResumeList proves the ops endpoints drive the same
// switches the runs obey: a Stop over laenenai.agentruntime.ops.v1 makes a run's
// tool call come back refused with the operator's reason, List shows the switch,
// and after a Resume over the ops endpoint the same tool call runs and its
// result reaches the model.
func TestOpsSwitchServiceStopResumeList(t *testing.T) {
	if testing.Short() {
		t.Skip("the end-to-end test needs Docker for Restate")
	}
	w := startE2EWorld(t)
	gw := startOpsGateway(t, w)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	// Stop the noop tool globally over the ops endpoint.
	if _, err := gw.ops.Stop(ctx, connect.NewRequest(&opsv1.StopRequest{
		Kind: "tool", Name: "noop", Reason: opsSwitchReason,
	})); err != nil {
		t.Fatalf("ops Stop: %v", err)
	}
	waitOpsTool(ctx, t, w, "noop", true)

	// List shows the switch, recorded by the operator the gateway identified.
	listed, err := gw.ops.List(ctx, connect.NewRequest(&opsv1.ListRequest{}))
	if err != nil {
		t.Fatalf("ops List: %v", err)
	}
	switches := listed.Msg.GetSwitches()
	if len(switches) != 1 {
		t.Fatalf("List returned %v, want the one switch", switches)
	}
	if got := switches[0]; got.GetKind() != "tool" || got.GetName() != "noop" ||
		got.GetTenant() != "" || got.GetReason() != opsSwitchReason || got.GetBy() != "dev-operator" {
		t.Fatalf("List returned %+v, want the global tool/noop switch set by dev-operator", got)
	}

	// A run's tool call is refused: the model sees the operator's reason.
	w.llm.script(func(call int) []string {
		if call == 1 {
			return e2eToolCall("noop")
		}
		return e2eText("after refusal")
	})
	refused := gw.run(ctx, t, w, "call the tool")
	if !runSaw(refused.Messages, "tool stopped by an operator: "+opsSwitchReason) {
		t.Fatalf("the model did not see the operator's stop: %+v", refused.Messages)
	}

	// Resume over the ops endpoint; the watcher drops the switch.
	if _, err := gw.ops.Resume(ctx, connect.NewRequest(&opsv1.ResumeRequest{
		Kind: "tool", Name: "noop",
	})); err != nil {
		t.Fatalf("ops Resume: %v", err)
	}
	waitOpsTool(ctx, t, w, "noop", false)
	listed, err = gw.ops.List(ctx, connect.NewRequest(&opsv1.ListRequest{}))
	if err != nil {
		t.Fatalf("ops List after Resume: %v", err)
	}
	if len(listed.Msg.GetSwitches()) != 0 {
		t.Fatalf("List after Resume returned %v, want no switches", listed.Msg.GetSwitches())
	}

	// The same tool call now runs and its result reaches the model.
	w.llm.script(func(call int) []string {
		if call == 1 {
			return e2eToolCall("noop")
		}
		return e2eText("after resume")
	})
	allowed := gw.run(ctx, t, w, "call the tool")
	if runSaw(allowed.Messages, "stopped by an operator") {
		t.Fatalf("the model still saw a stop after the resume: %+v", allowed.Messages)
	}
	if !runSaw(allowed.Messages, "ok") {
		t.Fatalf("the resumed tool's result never reached the model: %+v", allowed.Messages)
	}
}

// TestOperatorScopeTenantVsPlatform proves an operator's scope comes from the
// registry entry, never a request field: a tenant-scoped operator cannot set a
// global switch or another tenant's (permission_denied), its own tenant is
// allowed, and the switch records the operator's name as who set it.
func TestOperatorScopeTenantVsPlatform(t *testing.T) {
	t.Parallel()
	platformCert := approvalClientCert(t, "ops-platform")
	tenantCert := approvalClientCert(t, "ops-tenant")
	srv, js := startOpsTLSServer(t, []apigw.Operator{
		{Name: "platform", ClientCertSHA256: approvalCertPin(platformCert), PlatformAdmin: true},
		{
			Name: "acme-admin", ClientCertSHA256: approvalCertPin(tenantCert),
			Tenants: []apigw.OperatorTenant{{Issuer: authtest.DefaultIssuer, Tenant: "t1"}},
		},
	})
	ctx := controlTestContext(t)
	tenantOps := opsClientWith(t, srv, &tenantCert)
	platformOps := opsClientWith(t, srv, &platformCert)

	for name, req := range map[string]*connect.Request[opsv1.StopRequest]{
		"a global switch":  opsStopTool("python", "", "global"),
		"another tenant's": opsStopTool("python", "t2", "other tenant"),
	} {
		if _, err := tenantOps.Stop(ctx, req); connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Errorf("tenant operator setting %s: code = %v, want PermissionDenied (err: %v)",
				name, connect.CodeOf(err), err)
		}
	}
	if keys := opsSwitchKeys(ctx, t, js); len(keys) != 0 {
		t.Fatalf("the refused stops wrote %v, want no switches", keys)
	}

	// Its own tenant is allowed, and records the operator's name.
	if _, err := tenantOps.Stop(ctx, opsStopTool("python", "t1", "own tenant")); err != nil {
		t.Fatalf("tenant operator stopping its own tenant: %v", err)
	}
	stored := opsStoredSwitch(ctx, t, js, controls.KindTool, "python", tenancy.KeyFor(authtest.DefaultIssuer, "t1"))
	if stored.By != "acme-admin" {
		t.Errorf("the tenant stop records by = %q, want the operator's name", stored.By)
	}

	// A platform operator sets the global switch.
	if _, err := platformOps.Stop(ctx, opsStopTool("fetch_url", "", "global by platform")); err != nil {
		t.Fatalf("platform operator stopping globally: %v", err)
	}
	if keys := opsSwitchKeys(ctx, t, js); len(keys) != 2 {
		t.Fatalf("the controls bucket holds %v, want the tenant stop and the global stop", keys)
	}
}

// TestOperatorScopeIsIssuerQualified proves a tenant operator's scope is
// pinned to the issuer as well as the tenant id (C-1): an operator for
// (issuer A, tenant t1) stops t1 under A, and the same tenant id under
// issuer B — a trusted issuer — is permission_denied, with nothing written
// under B's key.
func TestOperatorScopeIsIssuerQualified(t *testing.T) {
	t.Parallel()
	const (
		issA = "https://a.example"
		issB = "https://b.example"
	)
	tenantCert := approvalClientCert(t, "ops-issuer-tenant")
	cfg := opsGatewayCfg([]apigw.Operator{{
		Name:             "acme-admin",
		ClientCertSHA256: approvalCertPin(tenantCert),
		Tenants:          []apigw.OperatorTenant{{Issuer: issA, Tenant: "t1"}},
	}}, false)
	cfg.App = controlRegistry(t, issA, issB)
	srv, js := startOpsTLSServerCfg(t, cfg)
	ctx := controlTestContext(t)
	tenantOps := opsClientWith(t, srv, &tenantCert)

	// Its own issuer's tenant is allowed.
	if _, err := tenantOps.Stop(ctx, connect.NewRequest(&opsv1.StopRequest{
		Kind: "runs", Tenant: "t1", Issuer: issA, Reason: "own issuer's tenant",
	})); err != nil {
		t.Fatalf("Stop t1 under A: %v", err)
	}

	// The same tenant id under the other trusted issuer is refused.
	if _, err := tenantOps.Stop(ctx, connect.NewRequest(&opsv1.StopRequest{
		Kind: "runs", Tenant: "t1", Issuer: issB, Reason: "other issuer's tenant",
	})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("Stop t1 under B: code = %v, want PermissionDenied (err: %v)", connect.CodeOf(err), err)
	}

	// Nothing was written but its own issuer's stop.
	if keys := opsSwitchKeys(ctx, t, js); len(keys) != 1 {
		t.Fatalf("the controls bucket holds %v, want only the own-issuer stop", keys)
	}
	stored := opsStoredSwitch(ctx, t, js, controls.KindRuns, "", tenancy.KeyFor(issA, "t1"))
	if stored.By != "acme-admin" {
		t.Errorf("by = %q, want the operator's name", stored.By)
	}
	bKey, err := controls.Key(controls.KindRuns, "", tenancy.KeyFor(issB, "t1"))
	if err != nil {
		t.Fatalf("controls.Key: %v", err)
	}
	kv, err := js.KeyValue(ctx, natsx.KVControls)
	if err != nil {
		t.Fatalf("controls bucket: %v", err)
	}
	if _, err := kv.Get(ctx, bKey); !errors.Is(err, jetstream.ErrKeyNotFound) {
		t.Errorf("the other issuer's key holds a switch: %v", err)
	}
}

// opsStoredSwitch reads one stored switch out of the controls bucket.
func opsStoredSwitch(ctx context.Context, t *testing.T, js jetstream.JetStream, kind controls.Kind, name string, tk tenancy.Key) controls.Switch {
	t.Helper()
	key, err := controls.Key(kind, name, tk)
	if err != nil {
		t.Fatalf("controls.Key: %v", err)
	}
	kv, err := js.KeyValue(ctx, natsx.KVControls)
	if err != nil {
		t.Fatalf("controls bucket: %v", err)
	}
	entry, err := kv.Get(ctx, key)
	if err != nil {
		t.Fatalf("read the switch at %s: %v", key, err)
	}
	var sw controls.Switch
	if err := json.Unmarshal(entry.Value(), &sw); err != nil {
		t.Fatalf("decode the switch: %v", err)
	}
	return sw
}
