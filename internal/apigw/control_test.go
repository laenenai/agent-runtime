package apigw_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/nats-io/nats.go/jetstream"

	opsv1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/ops/v1"
	opsv1connect "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/ops/v1/opsv1connect"
	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1/agentruntimev1connect"
	"github.com/laenenai/agent-runtime/internal/apigw"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/audit"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/authn/authtest"
	"github.com/laenenai/agent-runtime/internal/controls"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// The switch tests run the store, audit and validation rules through the
// operator service that owns the switches (ops.v1.SwitchService): an unpinned
// platform operator on a non-production gateway, reached over loopback with no
// certificate — the development rule. The run-token side (the app package's
// ControlService) appears only in the refusal proofs: no run-token role
// reaches a switch any more (S-2).
const switchTestOperator = "dev-operator"

// opsMovedMessage is the one answer the app package's Stop, Resume and List
// give. The tests assert it verbatim: a caller must learn where the switches
// went, and nothing else.
const opsMovedMessage = "operator switches moved to laenenai.agentruntime.ops.v1.SwitchService"

// newSwitchClients mounts one gateway with the unpinned development operator
// and returns its ops SwitchService client together with the app package's
// ControlService client, so one test can prove what each caller class may do.
func newSwitchClients(t *testing.T, cfg apigw.Config, js jetstream.JetStream) (opsv1connect.SwitchServiceClient, agentruntimev1connect.ControlServiceClient) {
	t.Helper()
	if cfg.DevAuth && cfg.JWKSURL == "" {
		cfg.JWKSURL = testJWKSURL
		cfg.Issuer = authtest.DefaultIssuer
		cfg.Replay = authn.NewMemoryReplayCache()
	}
	if cfg.Operators == nil {
		cfg.Operators = []apigw.Operator{{Name: switchTestOperator, PlatformAdmin: true}}
	}
	srv := httptest.NewServer(apigw.New(cfg, js, &fakeSender{}))
	t.Cleanup(srv.Close)
	hc := srv.Client()
	return opsv1connect.NewSwitchServiceClient(hc, srv.URL),
		agentruntimev1connect.NewControlServiceClient(hc, srv.URL)
}

// newControlClient mounts apigw.New and returns the app package's
// ControlService client. The app control surface is ApplyAppControl (the
// switch calls are proven through the ops service), so the tests that use
// this do not care about the operator registry.
func newControlClient(t *testing.T, cfg apigw.Config, js jetstream.JetStream) agentruntimev1connect.ControlServiceClient {
	t.Helper()
	_, control := newSwitchClients(t, cfg, js)
	return control
}

// controlRequest attaches a run token carrying role, for the caller's home
// tenant, to one control request. The target tenant is a request field.
func controlRequest[T any](msg *T, role, homeTenant, user string) *connect.Request[T] {
	req := connect.NewRequest(msg)
	roles := []string(nil)
	if role != "" {
		roles = []string{role}
	}
	raw, err := testRunIssuer.Mint(authn.RunClaims{
		Subject: user,
		Tenant:  homeTenant,
		Space:   "sp1",
		Thread:  "s1",
		Roles:   roles,
	}, authtest.Options{})
	if err != nil {
		req.Header().Set("Authorization", "Bearer token-mint-failed")
		return req
	}
	req.Header().Set("Authorization", "Bearer "+raw)
	return req
}

// controlTestContext bounds every control call in these tests.
func controlTestContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// controlRegistry builds an issuer registry with the named issuer entries, so
// a control request can name a tenant that belongs to a known app.
func controlRegistry(t *testing.T, issuers ...string) *appauth.Registry {
	t.Helper()
	var b strings.Builder
	b.WriteString("deployment_id: \"agent-runtime:test\"\nissuers:\n")
	for i, iss := range issuers {
		fmt.Fprintf(&b, "  - iss: %q\n    name: app-%d\n    jwks_url: %q\n    dev: true\n",
			iss, i, fmt.Sprintf("https://jwks.example/%d", i))
	}
	path := filepath.Join(t.TempDir(), "issuers.yaml")
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatalf("write issuer registry: %v", err)
	}
	reg, err := appauth.LoadIssuers(path, false)
	if err != nil {
		t.Fatalf("load issuer registry: %v", err)
	}
	return reg
}

// opsStop builds one stop request for the switch-body tests: a tenant scope
// names the issuer its tenant key is derived from.
func opsStop(kind controls.Kind, name, tenant, reason string) *connect.Request[opsv1.StopRequest] {
	issuer := ""
	if tenant != "" {
		issuer = authtest.DefaultIssuer
	}
	return connect.NewRequest(&opsv1.StopRequest{
		Kind: string(kind), Name: name, Tenant: tenant, Issuer: issuer, Reason: reason,
	})
}

// TestOperatorStopHitsTenantOfIssuer proves an operator's stop is scoped by the
// issuer the request names, not by the raw tenant id alone: two apps with the
// same tenant id must not share a switch.
func TestOperatorStopHitsTenantOfIssuer(t *testing.T) {
	t.Parallel()

	_, js := testenv.NATS(t)
	const (
		issA = "https://a.example"
		issB = "https://b.example"
	)
	ops, _ := newSwitchClients(t, apigw.Config{DevAuth: true, App: controlRegistry(t, issA, issB)}, js)
	ctx := controlTestContext(t)

	if _, err := ops.Stop(ctx, connect.NewRequest(&opsv1.StopRequest{
		Kind: "runs", Tenant: "t1", Issuer: issA, Reason: "A's runs are stopped",
	})); err != nil {
		t.Fatalf("Stop: %v", err)
	}

	watchCtx, stop := context.WithCancel(ctx)
	t.Cleanup(stop)
	w, err := controls.NewWatcher(watchCtx, js)
	if err != nil {
		t.Fatalf("NewWatcher: %v", err)
	}
	select {
	case <-w.Ready():
	case <-ctx.Done():
		t.Fatalf("control watcher not ready: %v", ctx.Err())
	}

	now := time.Now().UTC()
	if _, ok := w.Snapshot().RunsStopped(tenancy.KeyFor(issA, "t1"), now); !ok {
		t.Fatal("A's tenant is not stopped by its own issuer's switch")
	}
	if _, ok := w.Snapshot().RunsStopped(tenancy.KeyFor(issB, "t1"), now); ok {
		t.Fatal("A's switch stopped B's tenant with the same tenant id")
	}
}

// TestOperatorStopWithoutIssuerRefused proves a tenant-scoped request must name
// the issuer its tenant key is derived from; guessing one would make the stop
// silently miss.
func TestOperatorStopWithoutIssuerRefused(t *testing.T) {
	t.Parallel()

	_, js := testenv.NATS(t)
	ops, _ := newSwitchClients(t, apigw.Config{DevAuth: true}, js)
	ctx := controlTestContext(t)

	_, err := ops.Stop(ctx, connect.NewRequest(&opsv1.StopRequest{
		Kind: "runs", Tenant: "t1", Reason: "no issuer",
	}))
	if code := connect.CodeOf(err); code != connect.CodeInvalidArgument {
		t.Fatalf("code = %v, want InvalidArgument (err: %v)", code, err)
	}
	kv, err := js.KeyValue(ctx, natsx.KVControls)
	if err != nil {
		t.Fatalf("KeyValue: %v", err)
	}
	if keys, err := kv.Keys(ctx); err == nil && len(keys) != 0 {
		t.Fatalf("a refused stop wrote %v", keys)
	}
}

// TestOperatorStopUnknownIssuerRefused proves an issuer outside the gateway's
// trust set cannot be used to address a tenant.
func TestOperatorStopUnknownIssuerRefused(t *testing.T) {
	t.Parallel()

	_, js := testenv.NATS(t)
	ops, _ := newSwitchClients(t, apigw.Config{DevAuth: true, App: controlRegistry(t, "https://a.example")}, js)
	ctx := controlTestContext(t)

	_, err := ops.Stop(ctx, connect.NewRequest(&opsv1.StopRequest{
		Kind: "runs", Tenant: "t1", Issuer: "https://unknown.example", Reason: "unknown issuer",
	}))
	if code := connect.CodeOf(err); code != connect.CodeInvalidArgument {
		t.Fatalf("code = %v, want InvalidArgument (err: %v)", code, err)
	}
	kv, err := js.KeyValue(ctx, natsx.KVControls)
	if err != nil {
		t.Fatalf("KeyValue: %v", err)
	}
	if keys, err := kv.Keys(ctx); err == nil && len(keys) != 0 {
		t.Fatalf("a refused stop wrote %v", keys)
	}
}

// TestStopWritesKVAndAudits proves Stop stores the switch through controls.Key
// and publishes one audit record whose message ID is the KV revision. The
// switch records the operator the gateway identified, never a request field.
func TestStopWritesKVAndAudits(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	ops, _ := newSwitchClients(t, apigw.Config{DevAuth: true}, js)
	ctx := controlTestContext(t)

	before := time.Now().UTC()
	if _, err := ops.Stop(ctx, connect.NewRequest(&opsv1.StopRequest{
		Kind:        "tool",
		Name:        "python",
		Tenant:      "t1",
		Issuer:      authtest.DefaultIssuer,
		Reason:      "INC-2041 duplicate bookings",
		DurationSec: 3600,
	})); err != nil {
		t.Fatalf("Stop: %v", err)
	}

	key, err := controls.Key(controls.KindTool, "python", tenancy.KeyFor(authtest.DefaultIssuer, "t1"))
	if err != nil {
		t.Fatalf("controls.Key: %v", err)
	}
	kv, err := js.KeyValue(ctx, natsx.KVControls)
	if err != nil {
		t.Fatalf("KeyValue: %v", err)
	}
	entry, err := kv.Get(ctx, key)
	if err != nil {
		t.Fatalf("Get %q: %v", key, err)
	}
	var stored controls.Switch
	if err := json.Unmarshal(entry.Value(), &stored); err != nil {
		t.Fatalf("decode switch: %v", err)
	}
	if stored.State != "stopped" {
		t.Errorf("state = %q, want %q", stored.State, "stopped")
	}
	if stored.Reason != "INC-2041 duplicate bookings" || stored.By != switchTestOperator {
		t.Errorf("switch = %+v, want the request's reason and the operator's name", stored)
	}
	if stored.At.Before(before.Add(-time.Second)) || stored.At.After(time.Now().Add(time.Second)) {
		t.Errorf("at = %v, want the time of the request", stored.At)
	}
	if stored.Until == nil || !stored.Until.After(stored.At) {
		t.Fatalf("until = %v, want a future expiry", stored.Until)
	}
	if got := stored.Until.Sub(stored.At); got != time.Hour {
		t.Errorf("duration = %v, want 1h", got)
	}

	stream, err := js.Stream(ctx, natsx.StreamAuditEvents)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	wantKey := tenancy.KeyFor(authtest.DefaultIssuer, "t1")
	msg, err := stream.GetLastMsgForSubject(ctx, audit.ControlSubject(wantKey))
	if err != nil {
		t.Fatalf("GetLastMsgForSubject: %v", err)
	}
	if want := fmt.Sprintf("control/%d", entry.Revision()); msg.Header.Get("Nats-Msg-Id") != want {
		t.Errorf("Nats-Msg-Id = %q, want %q", msg.Header.Get("Nats-Msg-Id"), want)
	}
	var rec audit.ControlRecord
	if err := json.Unmarshal(msg.Data, &rec); err != nil {
		t.Fatalf("decode control record: %v", err)
	}
	if rec.Schema != audit.ControlSchema || rec.Action != audit.ActionStop {
		t.Errorf("record = %+v, want schema %q and action %q", rec, audit.ControlSchema, audit.ActionStop)
	}
	if rec.Kind != "tool" || rec.Name != "python" || rec.TenantKey != wantKey {
		t.Errorf("record scope = %s/%s/%s, want tool/python/%s", rec.Kind, rec.Name, rec.TenantKey, wantKey)
	}
	if rec.Reason != "INC-2041 duplicate bookings" || rec.By != switchTestOperator {
		t.Errorf("record = %+v, want the request's reason and the operator's name", rec)
	}
	if rec.Until == nil {
		t.Error("record until is nil, want the switch's expiry")
	}
}

// TestResumeDeletes proves Resume removes the key and audits the removal with
// the delete marker's revision.
func TestResumeDeletes(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	ops, _ := newSwitchClients(t, apigw.Config{DevAuth: true}, js)
	ctx := controlTestContext(t)

	if _, err := ops.Stop(ctx, opsStop(controls.KindSkill, "invoice-intake", "t1", "INC-7 bad skill")); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if _, err := ops.Resume(ctx, connect.NewRequest(&opsv1.ResumeRequest{
		Kind:   "skill",
		Name:   "invoice-intake",
		Tenant: "t1", Issuer: authtest.DefaultIssuer,
	})); err != nil {
		t.Fatalf("Resume: %v", err)
	}

	key, err := controls.Key(controls.KindSkill, "invoice-intake", tenancy.KeyFor(authtest.DefaultIssuer, "t1"))
	if err != nil {
		t.Fatalf("controls.Key: %v", err)
	}
	kv, err := js.KeyValue(ctx, natsx.KVControls)
	if err != nil {
		t.Fatalf("KeyValue: %v", err)
	}
	if _, err := kv.Get(ctx, key); !errors.Is(err, jetstream.ErrKeyNotFound) {
		t.Fatalf("Get after Resume = %v, want ErrKeyNotFound", err)
	}

	history, err := kv.History(ctx, key)
	if err != nil {
		t.Fatalf("History: %v", err)
	}
	if len(history) == 0 || history[len(history)-1].Operation() != jetstream.KeyValueDelete {
		t.Fatalf("history does not end with a delete marker: %+v", history)
	}
	revision := history[len(history)-1].Revision()

	stream, err := js.Stream(ctx, natsx.StreamAuditEvents)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	wantKey := tenancy.KeyFor(authtest.DefaultIssuer, "t1")
	msg, err := stream.GetLastMsgForSubject(ctx, audit.ControlSubject(wantKey))
	if err != nil {
		t.Fatalf("GetLastMsgForSubject: %v", err)
	}
	if want := fmt.Sprintf("control/%d", revision); msg.Header.Get("Nats-Msg-Id") != want {
		t.Errorf("Nats-Msg-Id = %q, want %q", msg.Header.Get("Nats-Msg-Id"), want)
	}
	var rec audit.ControlRecord
	if err := json.Unmarshal(msg.Data, &rec); err != nil {
		t.Fatalf("decode control record: %v", err)
	}
	if rec.Action != audit.ActionResume || rec.Kind != "skill" || rec.Name != "invoice-intake" || rec.TenantKey != wantKey {
		t.Errorf("record = %+v, want resume skill/invoice-intake/%s", rec, wantKey)
	}
	if rec.By != switchTestOperator {
		t.Errorf("by = %q, want the operator's name", rec.By)
	}
	if rec.PreviousReason != "INC-7 bad skill" {
		t.Errorf("previous reason = %q, want the removed switch's reason", rec.PreviousReason)
	}
}

// TestOperatorCannotTouchOtherTenant proves a tenant-scoped operator cannot
// set, remove or list another tenant's switches, and that a platform
// operator's switch in that other tenant stays.
func TestOperatorCannotTouchOtherTenant(t *testing.T) {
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

	// The platform operator sets tenant t2's switch; t1's operator must not
	// touch it.
	if _, err := platformOps.Stop(ctx, opsStopTool("fetch_url", "t2", "INC-9")); err != nil {
		t.Fatalf("platform Stop: %v", err)
	}

	tests := []struct {
		name string
		call func() error
	}{
		{
			name: "stop another tenant",
			call: func() error {
				_, err := tenantOps.Stop(ctx, opsStopTool("python", "t2", "nope"))
				return err
			},
		},
		{
			name: "resume another tenant",
			call: func() error {
				_, err := tenantOps.Resume(ctx, connect.NewRequest(&opsv1.ResumeRequest{
					Kind: "tool", Name: "fetch_url", Tenant: "t2", Issuer: authtest.DefaultIssuer,
				}))
				return err
			},
		},
		{
			name: "list another tenant",
			call: func() error {
				_, err := tenantOps.List(ctx, connect.NewRequest(&opsv1.ListRequest{
					Tenant: "t2", Issuer: authtest.DefaultIssuer,
				}))
				return err
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if code := connect.CodeOf(tt.call()); code != connect.CodePermissionDenied {
				t.Fatalf("code = %v, want PermissionDenied", code)
			}
		})
	}

	key, err := controls.Key(controls.KindTool, "fetch_url", tenancy.KeyFor(authtest.DefaultIssuer, "t2"))
	if err != nil {
		t.Fatalf("controls.Key: %v", err)
	}
	kv, err := js.KeyValue(ctx, natsx.KVControls)
	if err != nil {
		t.Fatalf("KeyValue: %v", err)
	}
	if _, err := kv.Get(ctx, key); err != nil {
		t.Errorf("the other tenant's switch was removed: %v", err)
	}
}

// TestAppAdminTokenCannotStop proves the app path is closed (S-2): a run
// token's roles — the tenant admin that could stop its own tenant, an
// unknown role, no role — all answer the one permission_denied that names
// where the switches went, none of them writes anything, and the header the
// old development path trusted stays ignored.
func TestAppAdminTokenCannotStop(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	_, control := newSwitchClients(t, apigw.Config{DevAuth: true}, js)
	ctx := controlTestContext(t)

	tests := []struct {
		name   string
		role   string
		tenant string
	}{
		{name: "tenant admin, its own tenant (previously allowed)", role: "admin", tenant: "t1"},
		{name: "tenant admin, global", role: "admin", tenant: ""},
		{name: "unknown role", role: "operator", tenant: "t1"},
		{name: "no role", role: "", tenant: "t1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			issuer := ""
			if tt.tenant != "" {
				issuer = authtest.DefaultIssuer
			}
			_, err := control.Stop(ctx, controlRequest(&v1.StopRequest{
				Kind: "tool", Name: "python", Tenant: tt.tenant, Issuer: issuer, Reason: "app stop",
			}, tt.role, "t1", "u1"))
			if code := connect.CodeOf(err); code != connect.CodePermissionDenied {
				t.Fatalf("code = %v, want PermissionDenied (err: %v)", code, err)
			}
			if !strings.Contains(err.Error(), opsMovedMessage) {
				t.Fatalf("error = %v, want it to name where the switches moved", err)
			}
		})
	}

	// The header the old development path trusted stays ignored: a member
	// token is refused even when it sends X-Role.
	req := withBearer(connect.NewRequest(&v1.StopRequest{
		Kind: "tool", Name: "python", Tenant: "t1", Issuer: authtest.DefaultIssuer, Reason: "header",
	}), tokenFor(t, "t1", "s1"))
	req.Header().Set("X-Role", "platform_admin")
	if _, err := control.Stop(ctx, req); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("X-Role header: code = %v, want PermissionDenied", connect.CodeOf(err))
	}

	kv, err := js.KeyValue(ctx, natsx.KVControls)
	if err != nil {
		t.Fatalf("KeyValue: %v", err)
	}
	keys, err := kv.Keys(ctx)
	if err != nil && !errors.Is(err, jetstream.ErrNoKeysFound) {
		t.Fatalf("Keys: %v", err)
	}
	if len(keys) != 0 {
		t.Errorf("refused stops wrote %v, want no switches", keys)
	}
}

// TestAppPlatformAdminTokenCannotResumeOperatorStop proves the S-2 invariant
// end to end: an operator stops every run over ops.v1, and a run token with
// roles ["platform_admin"] — which the app's own key can mint — cannot lift
// the stop through the app package. The stop stays in force.
func TestAppPlatformAdminTokenCannotResumeOperatorStop(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	ops, control := newSwitchClients(t, apigw.Config{DevAuth: true}, js)
	ctx := controlTestContext(t)

	// The operator stops all runs globally over ops.v1.
	if _, err := ops.Stop(ctx, connect.NewRequest(&opsv1.StopRequest{
		Kind: "runs", Reason: "operator incident stop",
	})); err != nil {
		t.Fatalf("ops Stop: %v", err)
	}

	_, err := control.Resume(ctx, controlRequest(&v1.ResumeRequest{
		Kind: "runs",
	}, "platform_admin", "t1", "app-admin"))
	if code := connect.CodeOf(err); code != connect.CodePermissionDenied {
		t.Fatalf("platform_admin Resume: code = %v, want PermissionDenied (err: %v)", code, err)
	}
	if !strings.Contains(err.Error(), opsMovedMessage) {
		t.Fatalf("error = %v, want it to name where the switches moved", err)
	}

	// The operator's stop is still in force.
	key, err := controls.Key(controls.KindRuns, "", tenancy.Key{})
	if err != nil {
		t.Fatalf("controls.Key: %v", err)
	}
	kv, err := js.KeyValue(ctx, natsx.KVControls)
	if err != nil {
		t.Fatalf("KeyValue: %v", err)
	}
	entry, err := kv.Get(ctx, key)
	if err != nil {
		t.Fatalf("the operator's stop was lifted: %v", err)
	}
	var stored controls.Switch
	if err := json.Unmarshal(entry.Value(), &stored); err != nil {
		t.Fatalf("decode switch: %v", err)
	}
	if stored.State != "stopped" || stored.Reason != "operator incident stop" || stored.By != switchTestOperator {
		t.Fatalf("switch = %+v, want the operator's global stop still in force", stored)
	}
}

// TestReasonRequired proves a stop without a usable reason is refused, and
// nothing is written.
func TestReasonRequired(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	ops, _ := newSwitchClients(t, apigw.Config{DevAuth: true}, js)
	ctx := controlTestContext(t)

	tests := []struct {
		name   string
		reason string
	}{
		{name: "empty", reason: ""},
		{name: "whitespace", reason: "   \t\n"},
		{name: "over 200 characters", reason: strings.Repeat("x", 201)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ops.Stop(ctx, opsStop(controls.KindTool, "python", "t1", tt.reason))
			if code := connect.CodeOf(err); code != connect.CodeInvalidArgument {
				t.Fatalf("code = %v, want InvalidArgument (err: %v)", code, err)
			}
		})
	}

	// Exactly 200 characters is allowed.
	if _, err := ops.Stop(ctx, opsStop(controls.KindTool, "python", "t1", strings.Repeat("x", 200))); err != nil {
		t.Fatalf("Stop with a 200-character reason: %v", err)
	}
}

// TestStopDurationLimit proves a stop may last at most thirty days.
func TestStopDurationLimit(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	ops, _ := newSwitchClients(t, apigw.Config{DevAuth: true}, js)
	ctx := controlTestContext(t)

	const maxStopSeconds = 30 * 24 * 60 * 60
	for _, seconds := range []int64{-1, maxStopSeconds + 1} {
		_, err := ops.Stop(ctx, connect.NewRequest(&opsv1.StopRequest{
			Kind: "tool", Name: "python", Tenant: "t1", Issuer: authtest.DefaultIssuer, Reason: "x", DurationSec: seconds,
		}))
		if code := connect.CodeOf(err); code != connect.CodeInvalidArgument {
			t.Errorf("duration %ds: code = %v, want InvalidArgument (err: %v)", seconds, code, err)
		}
	}

	if _, err := ops.Stop(ctx, connect.NewRequest(&opsv1.StopRequest{
		Kind: "tool", Name: "python", Tenant: "t1", Issuer: authtest.DefaultIssuer, Reason: "x", DurationSec: maxStopSeconds,
	})); err != nil {
		t.Fatalf("Stop for 30 days: %v", err)
	}
}

// TestListScoped proves List returns the global switches plus the requested
// tenant's, never another tenant's, and that a tenant-scoped operator cannot
// ask for the global scope.
func TestListScoped(t *testing.T) {
	t.Parallel()
	platformCert := approvalClientCert(t, "ops-list-platform")
	tenantCert := approvalClientCert(t, "ops-list-tenant")
	srv, _ := startOpsTLSServer(t, []apigw.Operator{
		{Name: "platform", ClientCertSHA256: approvalCertPin(platformCert), PlatformAdmin: true},
		{
			Name: "acme-admin", ClientCertSHA256: approvalCertPin(tenantCert),
			Tenants: []apigw.OperatorTenant{{Issuer: authtest.DefaultIssuer, Tenant: "t1"}},
		},
	})
	ctx := controlTestContext(t)
	platformOps := opsClientWith(t, srv, &platformCert)
	tenantOps := opsClientWith(t, srv, &tenantCert)

	stops := []*opsv1.StopRequest{
		{Kind: "tool", Name: "global_tool", Reason: "global"},
		{Kind: "tool", Name: "t1_tool", Tenant: "t1", Issuer: authtest.DefaultIssuer, Reason: "t1 only"},
		{Kind: "model", Name: "t2-model", Tenant: "t2", Issuer: authtest.DefaultIssuer, Reason: "t2 only"},
	}
	for _, stop := range stops {
		if _, err := platformOps.Stop(ctx, connect.NewRequest(stop)); err != nil {
			t.Fatalf("Stop %+v: %v", stop, err)
		}
	}

	tests := []struct {
		name   string
		ops    opsv1connect.SwitchServiceClient
		tenant string
		want   []string
		code   connect.Code
	}{
		{
			name: "platform operator global scope",
			ops:  platformOps, tenant: "",
			want: []string{"tool/global_tool/"},
		},
		{
			name: "platform operator one tenant",
			ops:  platformOps, tenant: "t1",
			want: []string{"tool/global_tool/", "tool/t1_tool/t1"},
		},
		{
			name: "tenant operator own tenant sees globals too",
			ops:  tenantOps, tenant: "t1",
			want: []string{"tool/global_tool/", "tool/t1_tool/t1"},
		},
		{
			name: "tenant operator cannot list the global scope",
			ops:  tenantOps, tenant: "",
			code: connect.CodePermissionDenied,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res, err := tt.ops.List(ctx, connect.NewRequest(&opsv1.ListRequest{
				Tenant: tt.tenant, Issuer: authtest.DefaultIssuer,
			}))
			if tt.code != 0 {
				if got := connect.CodeOf(err); got != tt.code {
					t.Fatalf("code = %v, want %v (err: %v)", got, tt.code, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("List: %v", err)
			}
			got := make([]string, 0, len(res.Msg.GetSwitches()))
			for _, sw := range res.Msg.GetSwitches() {
				got = append(got, sw.GetKind()+"/"+sw.GetName()+"/"+sw.GetTenant())
			}
			if strings.Join(got, ",") != strings.Join(tt.want, ",") {
				t.Errorf("switches = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestListScopedToOperatorIssuerTenant proves a tenant operator's List is
// scoped to its own (issuer, tenant) keys (C-1): it sees the global switches
// and its own issuer's, and the same tenant id under another trusted issuer
// is permission_denied — never listed.
func TestListScopedToOperatorIssuerTenant(t *testing.T) {
	t.Parallel()
	const (
		issA = "https://a.example"
		issB = "https://b.example"
	)
	platformCert := approvalClientCert(t, "ops-list-issuer-platform")
	tenantCert := approvalClientCert(t, "ops-list-issuer-tenant")
	cfg := opsGatewayCfg([]apigw.Operator{
		{Name: "platform", ClientCertSHA256: approvalCertPin(platformCert), PlatformAdmin: true},
		{
			Name: "acme-admin", ClientCertSHA256: approvalCertPin(tenantCert),
			Tenants: []apigw.OperatorTenant{{Issuer: issA, Tenant: "t1"}},
		},
	}, false)
	cfg.App = controlRegistry(t, issA, issB)
	srv, _ := startOpsTLSServerCfg(t, cfg)
	ctx := controlTestContext(t)
	platformOps := opsClientWith(t, srv, &platformCert)
	tenantOps := opsClientWith(t, srv, &tenantCert)

	// One switch in each scope: the global one, and the same tenant id
	// under both issuers.
	for _, stop := range []*opsv1.StopRequest{
		{Kind: "tool", Name: "global_tool", Reason: "global"},
		{Kind: "tool", Name: "a_tool", Tenant: "t1", Issuer: issA, Reason: "A"},
		{Kind: "tool", Name: "b_tool", Tenant: "t1", Issuer: issB, Reason: "B"},
	} {
		if _, err := platformOps.Stop(ctx, connect.NewRequest(stop)); err != nil {
			t.Fatalf("Stop %+v: %v", stop, err)
		}
	}

	// Its own issuer's tenant: the global switches and its own keys, never
	// the other issuer's.
	res, err := tenantOps.List(ctx, connect.NewRequest(&opsv1.ListRequest{Tenant: "t1", Issuer: issA}))
	if err != nil {
		t.Fatalf("List t1 under A: %v", err)
	}
	got := make([]string, 0, len(res.Msg.GetSwitches()))
	for _, sw := range res.Msg.GetSwitches() {
		got = append(got, sw.GetKind()+"/"+sw.GetName()+"/"+sw.GetTenant())
	}
	if want := "tool/global_tool/,tool/a_tool/t1"; strings.Join(got, ",") != want {
		t.Errorf("switches = %v, want %v", got, want)
	}

	// The same tenant id under the other issuer is refused, never listed.
	if _, err := tenantOps.List(ctx, connect.NewRequest(&opsv1.ListRequest{Tenant: "t1", Issuer: issB})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("List t1 under B: code = %v, want PermissionDenied (err: %v)", connect.CodeOf(err), err)
	}
}
