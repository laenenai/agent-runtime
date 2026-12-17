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

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1/agentruntimev1connect"
	"github.com/laenenai/agent-runtime/internal/apigw"
	"github.com/laenenai/agent-runtime/internal/audit"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/authn/authtest"
	"github.com/laenenai/agent-runtime/internal/controls"
	"github.com/laenenai/agent-runtime/internal/kinauth"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// newControlClient mounts apigw.New and returns a ControlService client.
func newControlClient(t *testing.T, cfg apigw.Config, js jetstream.JetStream) agentruntimev1connect.ControlServiceClient {
	t.Helper()
	if cfg.DevAuth && cfg.JWKSURL == "" {
		cfg.JWKSURL = testJWKSURL
		cfg.Issuer = authtest.DefaultIssuer
		cfg.Replay = authn.NewMemoryReplayCache()
	}
	srv := httptest.NewServer(apigw.New(cfg, js, &fakeSender{}))
	t.Cleanup(srv.Close)
	return agentruntimev1connect.NewControlServiceClient(srv.Client(), srv.URL)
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
func controlRegistry(t *testing.T, issuers ...string) *kinauth.Registry {
	t.Helper()
	var b strings.Builder
	b.WriteString("deployment_id: \"agent-runtime:test\"\nissuers:\n")
	for i, iss := range issuers {
		fmt.Fprintf(&b, "  - iss: %q\n    jwks_url: %q\n    typs: [kin-thread-settings+jwt, kin-message+jwt, kin-approval+jwt, kin-control+jwt]\n    dev: true\n",
			iss, fmt.Sprintf("https://jwks.example/%d", i))
	}
	path := filepath.Join(t.TempDir(), "issuers.yaml")
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatalf("write issuer registry: %v", err)
	}
	reg, err := kinauth.LoadIssuers(path, false)
	if err != nil {
		t.Fatalf("load issuer registry: %v", err)
	}
	return reg
}

// TestOperatorStopHitsTenantOfIssuer proves an operator's stop is scoped by the
// issuer the request names, not by the caller's issuer and not by the raw
// tenant id alone: two apps with the same tenant id must not share a switch.
func TestOperatorStopHitsTenantOfIssuer(t *testing.T) {
	t.Parallel()

	_, js := testenv.NATS(t)
	const (
		issA = "https://a.example"
		issB = "https://b.example"
	)
	c := newControlClient(t, apigw.Config{DevAuth: true, Kin: controlRegistry(t, issA, issB)}, js)
	ctx := controlTestContext(t)

	if _, err := c.Stop(ctx, controlRequest(&v1.StopRequest{
		Kind: "runs", Tenant: "t1", Issuer: issA, Reason: "A's runs are stopped",
	}, "platform_admin", "t1", "u1")); err != nil {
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
	c := newControlClient(t, apigw.Config{DevAuth: true}, js)
	ctx := controlTestContext(t)

	_, err := c.Stop(ctx, controlRequest(&v1.StopRequest{
		Kind: "runs", Tenant: "t1", Reason: "no issuer",
	}, "platform_admin", "t1", "u1"))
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
	c := newControlClient(t, apigw.Config{DevAuth: true, Kin: controlRegistry(t, "https://a.example")}, js)
	ctx := controlTestContext(t)

	_, err := c.Stop(ctx, controlRequest(&v1.StopRequest{
		Kind: "runs", Tenant: "t1", Issuer: "https://unknown.example", Reason: "unknown issuer",
	}, "platform_admin", "t1", "u1"))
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
// and publishes one audit record whose message ID is the KV revision.
func TestStopWritesKVAndAudits(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	c := newControlClient(t, apigw.Config{DevAuth: true}, js)
	ctx := controlTestContext(t)

	before := time.Now().UTC()
	_, err := c.Stop(ctx, controlRequest(&v1.StopRequest{
		Kind:        "tool",
		Name:        "python",
		Tenant:      "t1",
		Issuer:      authtest.DefaultIssuer,
		Reason:      "INC-2041 duplicate bookings",
		DurationSec: 3600,
	}, "platform_admin", "t1", "u1"))
	if err != nil {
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
	if stored.Reason != "INC-2041 duplicate bookings" || stored.By != "u1" {
		t.Errorf("switch = %+v, want the request's reason and user", stored)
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
	if rec.Reason != "INC-2041 duplicate bookings" || rec.By != "u1" {
		t.Errorf("record = %+v, want the request's reason and user", rec)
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
	c := newControlClient(t, apigw.Config{DevAuth: true}, js)
	ctx := controlTestContext(t)

	stop := &v1.StopRequest{
		Kind:   "skill",
		Name:   "invoice-intake",
		Tenant: "t1", Issuer: authtest.DefaultIssuer,
		Reason: "INC-7 bad skill",
	}
	if _, err := c.Stop(ctx, controlRequest(stop, "platform_admin", "t1", "u1")); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if _, err := c.Resume(ctx, controlRequest(&v1.ResumeRequest{
		Kind:   "skill",
		Name:   "invoice-intake",
		Tenant: "t1", Issuer: authtest.DefaultIssuer,
	}, "platform_admin", "t1", "u2")); err != nil {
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
	if rec.By != "u2" {
		t.Errorf("by = %q, want u2", rec.By)
	}
	if rec.PreviousReason != "INC-7 bad skill" {
		t.Errorf("previous reason = %q, want the removed switch's reason", rec.PreviousReason)
	}
}

// TestTenantAdminCannotSetGlobal proves a tenant admin can never set a global
// switch, and that a role the API does not know is refused outright.
func TestTenantAdminCannotSetGlobal(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	c := newControlClient(t, apigw.Config{DevAuth: true}, js)
	ctx := controlTestContext(t)

	tests := []struct {
		name string
		role string
	}{
		{name: "tenant admin", role: "admin"},
		{name: "unknown role", role: "operator"},
		{name: "no role", role: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := c.Stop(ctx, controlRequest(&v1.StopRequest{
				Kind:   "tool",
				Name:   "python",
				Tenant: "",
				Reason: "global stop",
			}, tt.role, "t1", "u1"))
			if code := connect.CodeOf(err); code != connect.CodePermissionDenied {
				t.Fatalf("code = %v, want PermissionDenied (err: %v)", code, err)
			}
		})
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

// TestTenantAdminCannotTouchOtherTenant proves a tenant admin cannot set,
// remove or list another tenant's switches.
func TestTenantAdminCannotTouchOtherTenant(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	c := newControlClient(t, apigw.Config{DevAuth: true}, js)
	ctx := controlTestContext(t)

	// A platform admin sets tenant t2's switch; t1's admin must not remove it.
	if _, err := c.Stop(ctx, controlRequest(&v1.StopRequest{
		Kind:   "tool",
		Name:   "fetch_url",
		Tenant: "t2", Issuer: authtest.DefaultIssuer,
		Reason: "INC-9",
	}, "platform_admin", "t2", "admin")); err != nil {
		t.Fatalf("platform Stop: %v", err)
	}

	tests := []struct {
		name string
		call func() error
	}{
		{
			name: "stop another tenant",
			call: func() error {
				_, err := c.Stop(ctx, controlRequest(&v1.StopRequest{
					Kind: "tool", Name: "python", Tenant: "t2", Issuer: authtest.DefaultIssuer, Reason: "nope",
				}, "admin", "t1", "u1"))
				return err
			},
		},
		{
			name: "resume another tenant",
			call: func() error {
				_, err := c.Resume(ctx, controlRequest(&v1.ResumeRequest{
					Kind: "tool", Name: "fetch_url", Tenant: "t2", Issuer: authtest.DefaultIssuer,
				}, "admin", "t1", "u1"))
				return err
			},
		},
		{
			name: "list another tenant",
			call: func() error {
				_, err := c.List(ctx, controlRequest(&v1.ListRequest{
					Tenant: "t2", Issuer: authtest.DefaultIssuer,
				}, "admin", "t1", "u1"))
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

// TestControlRolesFromToken proves ControlService takes platform_admin and
// admin from the verified run token: an admin may stop its own tenant's
// switches, no token role may be supplied by the removed X-Role header, and
// only a platform_admin may stop a global switch.
func TestControlRolesFromToken(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	c := newControlClient(t, apigw.Config{DevAuth: true}, js)
	ctx := controlTestContext(t)

	if _, err := c.Stop(ctx, controlRequest(&v1.StopRequest{
		Kind: "tool", Name: "python", Tenant: "t1", Issuer: authtest.DefaultIssuer, Reason: "own tenant",
	}, "admin", "t1", "u1")); err != nil {
		t.Fatalf("tenant admin stopping its own tenant: %v", err)
	}

	if _, err := c.Stop(ctx, controlRequest(&v1.StopRequest{
		Kind: "tool", Name: "python", Tenant: "", Reason: "global",
	}, "admin", "t1", "u1")); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("tenant admin stopping a global switch: code = %v, want PermissionDenied", connect.CodeOf(err))
	}

	// The header the old development path trusted is gone: a token with no
	// control role is refused even when it sends X-Role.
	req := withBearer(connect.NewRequest(&v1.StopRequest{
		Kind: "tool", Name: "python", Tenant: "", Reason: "global",
	}), tokenFor(t, "t1", "s1"))
	req.Header().Set("X-Role", "platform_admin")
	if _, err := c.Stop(ctx, req); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("X-Role header: code = %v, want PermissionDenied", connect.CodeOf(err))
	}

	if _, err := c.Stop(ctx, controlRequest(&v1.StopRequest{
		Kind: "tool", Name: "python", Tenant: "", Reason: "global",
	}, "platform_admin", "t1", "u1")); err != nil {
		t.Fatalf("platform admin stopping a global switch: %v", err)
	}
}

// TestReasonRequired proves a stop without a usable reason is refused, and
// nothing is written.
func TestReasonRequired(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	c := newControlClient(t, apigw.Config{DevAuth: true}, js)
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
			_, err := c.Stop(ctx, controlRequest(&v1.StopRequest{
				Kind: "tool", Name: "python", Tenant: "t1", Issuer: authtest.DefaultIssuer, Reason: tt.reason,
			}, "platform_admin", "t1", "u1"))
			if code := connect.CodeOf(err); code != connect.CodeInvalidArgument {
				t.Fatalf("code = %v, want InvalidArgument (err: %v)", code, err)
			}
		})
	}

	// Exactly 200 characters is allowed.
	if _, err := c.Stop(ctx, controlRequest(&v1.StopRequest{
		Kind: "tool", Name: "python", Tenant: "t1", Issuer: authtest.DefaultIssuer, Reason: strings.Repeat("x", 200),
	}, "platform_admin", "t1", "u1")); err != nil {
		t.Fatalf("Stop with a 200-character reason: %v", err)
	}
}

// TestStopDurationLimit proves a stop may last at most thirty days.
func TestStopDurationLimit(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	c := newControlClient(t, apigw.Config{DevAuth: true}, js)
	ctx := controlTestContext(t)

	const maxStopSeconds = 30 * 24 * 60 * 60
	for _, seconds := range []int64{-1, maxStopSeconds + 1} {
		_, err := c.Stop(ctx, controlRequest(&v1.StopRequest{
			Kind: "tool", Name: "python", Tenant: "t1", Issuer: authtest.DefaultIssuer, Reason: "x", DurationSec: seconds,
		}, "platform_admin", "t1", "u1"))
		if code := connect.CodeOf(err); code != connect.CodeInvalidArgument {
			t.Errorf("duration %ds: code = %v, want InvalidArgument (err: %v)", seconds, code, err)
		}
	}

	if _, err := c.Stop(ctx, controlRequest(&v1.StopRequest{
		Kind: "tool", Name: "python", Tenant: "t1", Issuer: authtest.DefaultIssuer, Reason: "x", DurationSec: maxStopSeconds,
	}, "platform_admin", "t1", "u1")); err != nil {
		t.Fatalf("Stop for 30 days: %v", err)
	}
}

// TestListScoped proves List returns the global switches plus the requested
// tenant's, never another tenant's, and that a tenant admin cannot ask for the
// global scope.
func TestListScoped(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	c := newControlClient(t, apigw.Config{DevAuth: true}, js)
	ctx := controlTestContext(t)

	stops := []*v1.StopRequest{
		{Kind: "tool", Name: "global_tool", Reason: "global"},
		{Kind: "tool", Name: "t1_tool", Tenant: "t1", Issuer: authtest.DefaultIssuer, Reason: "t1 only"},
		{Kind: "model", Name: "t2-model", Tenant: "t2", Issuer: authtest.DefaultIssuer, Reason: "t2 only"},
	}
	for _, stop := range stops {
		if _, err := c.Stop(ctx, controlRequest(stop, "platform_admin", "t1", "u1")); err != nil {
			t.Fatalf("Stop %+v: %v", stop, err)
		}
	}

	tests := []struct {
		name   string
		role   string
		home   string
		tenant string
		want   []string
		code   connect.Code
	}{
		{
			name: "platform admin global scope",
			role: "platform_admin", home: "t1", tenant: "",
			want: []string{"tool/global_tool/"},
		},
		{
			name: "platform admin one tenant",
			role: "platform_admin", home: "t1", tenant: "t1",
			want: []string{"tool/global_tool/", "tool/t1_tool/t1"},
		},
		{
			name: "tenant admin own tenant sees globals too",
			role: "admin", home: "t1", tenant: "t1",
			want: []string{"tool/global_tool/", "tool/t1_tool/t1"},
		},
		{
			name: "tenant admin cannot list the global scope",
			role: "admin", home: "t1", tenant: "",
			code: connect.CodePermissionDenied,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res, err := c.List(ctx, controlRequest(&v1.ListRequest{
				Tenant: tt.tenant, Issuer: authtest.DefaultIssuer,
			}, tt.role, tt.home, "u1"))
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
