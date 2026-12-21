package apigw_test

import (
	"context"
	"crypto/tls"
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

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1/agentruntimev1connect"
	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/apigw"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/appcontrols"
	"github.com/laenenai/agent-runtime/internal/appfake"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

const (
	controlAppIssuer     = "https://app.example"
	controlOtherIssuer   = "https://other.example"
	controlAppDeployment = "agent-runtime:test"
)

type appCancelCall struct {
	service   string
	key       string
	handler   string
	input     agent.CancelInput
	remaining time.Duration
}

type controlSender struct {
	mu       sync.Mutex
	settings map[string]appauth.Settings
	// owners answers ThreadIndex/Owner by internal thread id. A missing
	// entry falls back to the owner implied by a settings entry, so fixtures
	// that only seed settings keep working.
	owners          map[string]agent.ThreadOwner
	err             error
	appCancelResult appcontrols.Result
	appCancelErr    error
	cancelCalls     []appCancelCall
	endThreadCalls  []agent.EndThreadInput
}

func (s *controlSender) Call(ctx context.Context, service, key, handler string, in, out any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	if service == "AppControl" && handler == "Cancel" {
		input, ok := in.(agent.CancelInput)
		if !ok {
			return fmt.Errorf("apigw_test: unexpected cancel input %T", in)
		}
		var remaining time.Duration
		if deadline, ok := ctx.Deadline(); ok {
			remaining = time.Until(deadline)
		}
		s.cancelCalls = append(s.cancelCalls, appCancelCall{
			service: service, key: key, handler: handler, input: input, remaining: remaining,
		})
		if s.appCancelErr != nil {
			return s.appCancelErr
		}
		result, ok := out.(*appcontrols.Result)
		if !ok {
			return fmt.Errorf("apigw_test: unexpected cancel output %T", out)
		}
		*result = s.appCancelResult
		return nil
	}
	if service == "AppControl" && handler == "EndThread" {
		input, ok := in.(agent.EndThreadInput)
		if !ok {
			return fmt.Errorf("apigw_test: unexpected end_thread input %T", in)
		}
		s.endThreadCalls = append(s.endThreadCalls, input)
		if s.appCancelErr != nil {
			return s.appCancelErr
		}
		result, ok := out.(*appcontrols.Result)
		if !ok {
			return fmt.Errorf("apigw_test: unexpected end_thread output %T", out)
		}
		*result = s.appCancelResult
		return nil
	}
	if service == agent.ThreadGateServiceName && handler == "Owner" {
		key = in.(agent.GateOwnerInput).ThreadID
		owner, ok := s.owners[key]
		if !ok {
			for threadKey, settings := range s.settings {
				if _, at, found := strings.Cut(threadKey, "/"); found && at == key {
					owner, ok = agent.ThreadOwner{Tenant: settings.Tenant, Thread: settings.Thread}, true
					break
				}
			}
		}
		if !ok {
			return restatex.NewHTTPError(http.StatusNotFound, "thread id is not known")
		}
		if out, isOwner := out.(*agent.ThreadOwner); isOwner {
			*out = owner
		}
		return nil
	}
	if service == agent.ThreadGateServiceName && handler == "Settings" {
		key = in.(agent.GateThreadInput).ThreadKey
		got, ok := s.settings[key]
		if !ok {
			return restatex.NewHTTPError(http.StatusNotFound, "thread has no App settings")
		}
		if out, ok := out.(*appauth.Settings); ok {
			*out = got
		}
		return nil
	}
	return fmt.Errorf("apigw_test: unexpected control sender call %s/%s/%s", service, key, handler)
}

func (s *controlSender) ResolveAwakeable(context.Context, string, any) error { return nil }

type controlAppOpts struct {
	pinA         string
	pinB         string
	settings     map[string]appauth.Settings
	owners       map[string]agent.ThreadOwner
	withOtherApp bool
}

type controlAppFixture struct {
	t      *testing.T
	js     jetstream.JetStream
	server *httptest.Server
	app    *appfake.App
	appB   *appfake.App
	sender *controlSender
	seq    int
}

func newControlAppFixture(t *testing.T, opts controlAppOpts) *controlAppFixture {
	t.Helper()
	_, js := testenv.NATS(t)
	app := appfake.Start(t, appfake.Options{Iss: controlAppIssuer, DeploymentID: controlAppDeployment})
	var appB *appfake.App
	doc := fmt.Sprintf("deployment_id: %s\nissuers:\n  - iss: %s\n    name: app\n    jwks_url: %s\n",
		controlAppDeployment, controlAppIssuer, app.JWKSURL())
	if opts.pinA != "" {
		doc += fmt.Sprintf("    client_cert_sha256: %q\n", opts.pinA)
	}
	doc += "    dev: true\n"
	if opts.withOtherApp {
		appB = appfake.Start(t, appfake.Options{Iss: controlOtherIssuer, DeploymentID: controlAppDeployment})
		doc += fmt.Sprintf("  - iss: %s\n    name: other-app\n    jwks_url: %s\n", controlOtherIssuer, appB.JWKSURL())
		if opts.pinB != "" {
			doc += fmt.Sprintf("    client_cert_sha256: %q\n", opts.pinB)
		}
		doc += "    dev: true\n"
	}
	path := filepath.Join(t.TempDir(), "issuers.yaml")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatalf("write issuers: %v", err)
	}
	reg, err := appauth.LoadIssuers(path, false)
	if err != nil {
		t.Fatalf("LoadIssuers: %v", err)
	}
	sender := &controlSender{settings: opts.settings, owners: opts.owners}
	if sender.settings == nil {
		sender.settings = map[string]appauth.Settings{}
	}
	srv := httptest.NewUnstartedServer(apigw.New(apigw.Config{
		DevAuth:      true,
		App:          reg,
		DeploymentID: controlAppDeployment,
		Replay:       authn.NewMemoryReplayCache(),
	}, js, sender))
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return &controlAppFixture{t: t, js: js, server: srv, app: app, appB: appB, sender: sender}
}

func (f *controlAppFixture) clientWith(cert *tls.Certificate) agentruntimev1connect.ControlServiceClient {
	if cert == nil {
		return agentruntimev1connect.NewControlServiceClient(f.server.Client(), f.server.URL)
	}
	return agentruntimev1connect.NewControlServiceClient(clientWithCert(f.t, f.server, *cert), f.server.URL)
}

func (f *controlAppFixture) command(on *appfake.App, claims map[string]any) string {
	f.t.Helper()
	f.seq++
	now := time.Now()
	doc := map[string]any{
		"tenant":           "t1",
		"action":           "stop",
		"reason":           "incident",
		"seq":              1,
		"decided":          now.Unix(),
		"duration_seconds": 0,
		"jti":              fmt.Sprintf("ctl-jti-%d-%d", now.UnixNano(), f.seq),
		"iat":              now.Unix(),
		"exp":              now.Unix() + 300,
	}
	for k, v := range claims {
		doc[k] = v
	}
	return on.SignControl(doc)
}

func applyControl(ctx context.Context, c agentruntimev1connect.ControlServiceClient, raw string) (*v1.ApplyAppControlResponse, error) {
	res, err := c.ApplyAppControl(ctx, connect.NewRequest(&v1.ApplyAppControlRequest{Command: raw}))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

// appControlKeys lists the app stop records in controls and the app cancel
// records in app_cancels.
func appControlKeys(ctx context.Context, t *testing.T, js jetstream.JetStream) []string {
	t.Helper()
	var out []string
	for _, src := range []struct{ bucket, prefix string }{
		{natsx.KVControls, "app."},
		{natsx.KVAppCancels, "appcancel."},
	} {
		kv, err := js.KeyValue(ctx, src.bucket)
		if err != nil {
			t.Fatalf("%s bucket: %v", src.bucket, err)
		}
		keys, err := kv.Keys(ctx)
		if err != nil {
			continue
		}
		for _, key := range keys {
			if strings.HasPrefix(key, src.prefix) {
				out = append(out, key)
			}
		}
	}
	return out
}

func threadSettingsKey(iss, tenant, thread string) string {
	return agent.ThreadKey(tenancy.KeyFor(iss, tenant), appauth.InternalThreadID(iss, thread))
}

func TestApplyAppControlRequiresServiceCredential(t *testing.T) {
	cert := approvalClientCert(t, "app-a")
	pin := approvalCertPin(cert)
	wrong := approvalClientCert(t, "wrong")
	f := newControlAppFixture(t, controlAppOpts{pinA: pin})
	ctx := controlTestContext(t)
	for name, c := range map[string]agentruntimev1connect.ControlServiceClient{
		"no certificate":    f.clientWith(nil),
		"wrong certificate": f.clientWith(&wrong),
	} {
		raw := f.command(f.app, map[string]any{"target": map[string]any{"kind": "tool", "name": "app/guarded"}})
		if _, err := applyControl(ctx, c, raw); connect.CodeOf(err) != connect.CodeUnauthenticated {
			t.Errorf("%s: code = %v, want Unauthenticated (err: %v)", name, connect.CodeOf(err), err)
		}
	}
	if keys := appControlKeys(ctx, t, f.js); len(keys) != 0 {
		t.Fatalf("refused calls wrote %v", keys)
	}
	// A fresh command with the pinned certificate is accepted.
	raw := f.command(f.app, map[string]any{"target": map[string]any{"kind": "tool", "name": "app/guarded"}})
	if _, err := applyControl(ctx, f.clientWith(&cert), raw); err != nil {
		t.Fatalf("ApplyAppControl with the pinned certificate: %v", err)
	}
}

func TestApplyAppControlCredentialOfOtherIssuer(t *testing.T) {
	certA := approvalClientCert(t, "app-a")
	pinA := approvalCertPin(certA)
	certB := approvalClientCert(t, "app-b")
	pinB := approvalCertPin(certB)
	f := newControlAppFixture(t, controlAppOpts{pinA: pinA, pinB: pinB, withOtherApp: true})
	ctx := controlTestContext(t)
	raw := f.command(f.app, map[string]any{"target": map[string]any{"kind": "tool", "name": "app/guarded"}})
	if _, err := applyControl(ctx, f.clientWith(&certB), raw); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("issuer A command with issuer B certificate: code = %v, want Unauthenticated (err: %v)", connect.CodeOf(err), err)
	}
	if keys := appControlKeys(ctx, t, f.js); len(keys) != 0 {
		t.Fatalf("refused call wrote %v", keys)
	}
	raw = f.command(f.app, map[string]any{"target": map[string]any{"kind": "tool", "name": "app/guarded"}})
	if _, err := applyControl(ctx, f.clientWith(&certA), raw); err != nil {
		t.Fatalf("issuer A command with issuer A certificate: %v", err)
	}
}

func TestThreadTargetSpaceMismatchRefused(t *testing.T) {
	key := threadSettingsKey(controlAppIssuer, "t1", "s1")
	settings := appauth.Settings{Iss: controlAppIssuer, Tenant: "t1", Thread: "s1", Space: "spc_1"}
	f := newControlAppFixture(t, controlAppOpts{settings: map[string]appauth.Settings{key: settings}})
	ctx := controlTestContext(t)
	client := f.clientWith(nil)

	bad := f.command(f.app, map[string]any{
		"target": map[string]any{"kind": "thread", "id": "s1", "space": "spc_2"},
	})
	if _, err := applyControl(ctx, client, bad); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("mismatched thread space code = %v, want InvalidArgument (err: %v)", connect.CodeOf(err), err)
	}
	if keys := appControlKeys(ctx, t, f.js); len(keys) != 0 {
		t.Fatalf("mismatched target wrote %v", keys)
	}

	good := f.command(f.app, map[string]any{
		"target": map[string]any{"kind": "thread", "id": "s1", "space": "spc_1"},
	})
	if res, err := applyControl(ctx, client, good); err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("matching thread space = %v, %v; want applied", res, err)
	}
	// The space was a check, not part of the target: the stored key ignores it.
	want := appcontrols.StopKey(tenancy.KeyFor(controlAppIssuer, "t1"), "thread", appauth.InternalThreadID(controlAppIssuer, "s1"), "", "")
	if keys := appControlKeys(ctx, t, f.js); len(keys) != 1 || keys[0] != want {
		t.Fatalf("keys = %v, want [%q]", keys, want)
	}
}

func TestTargetMustBelongToTenant(t *testing.T) {
	ctx := controlTestContext(t)
	keyA := threadSettingsKey(controlAppIssuer, "t1", "s1")
	f := newControlAppFixture(t, controlAppOpts{
		withOtherApp: true,
		settings: map[string]appauth.Settings{
			keyA: {Iss: controlAppIssuer, Tenant: "t1", Thread: "s1", Space: "spc_1"},
		},
	})
	records, err := runrecord.Open(ctx, f.js)
	if err != nil {
		t.Fatalf("runrecord.Open: %v", err)
	}
	tkA := tenancy.KeyFor(controlAppIssuer, "t1")
	if err := records.Put(ctx, "r1", runrecord.Record{
		TenantKey: tkA,
		IssuerKey: tenancy.IssuerKeyFor(controlAppIssuer),
		AT:        appauth.InternalThreadID(controlAppIssuer, "s1"),
		MJTI:      "mjti1",
		State:     runrecord.StateRunning,
	}); err != nil {
		t.Fatalf("runrecord.Put: %v", err)
	}
	client := f.clientWith(nil)
	tkBCommand := f.command(f.appB, map[string]any{
		"target": map[string]any{"kind": "run", "id": "r1"},
	})
	if _, err := applyControl(ctx, client, tkBCommand); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("other issuer's run target code = %v, want NotFound (err: %v)", connect.CodeOf(err), err)
	}
	otherThread := f.command(f.appB, map[string]any{
		"target": map[string]any{"kind": "thread", "id": "s1"},
	})
	if _, err := applyControl(ctx, client, otherThread); err == nil {
		t.Fatal("other issuer's thread target was accepted")
	}
	if keys := appControlKeys(ctx, t, f.js); len(keys) != 0 {
		t.Fatalf("refused targets wrote %v", keys)
	}
	ownRun := f.command(f.app, map[string]any{
		"target": map[string]any{"kind": "run", "id": "r1"},
	})
	if res, err := applyControl(ctx, client, ownRun); err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("own run target = %v, %v; want applied", res, err)
	}
}

// TestRunTargetSpaceMismatchRefused proves a run target's optional space must
// equal its thread's current space, exactly as for a thread target.
func TestRunTargetSpaceMismatchRefused(t *testing.T) {
	ctx := controlTestContext(t)
	key := threadSettingsKey(controlAppIssuer, "t1", "s1")
	f := newControlAppFixture(t, controlAppOpts{
		settings: map[string]appauth.Settings{
			key: {Iss: controlAppIssuer, Tenant: "t1", Thread: "s1", Space: "spc_1"},
		},
	})
	records, err := runrecord.Open(ctx, f.js)
	if err != nil {
		t.Fatalf("runrecord.Open: %v", err)
	}
	if err := records.Put(ctx, "r1", runrecord.Record{
		TenantKey: tenancy.KeyFor(controlAppIssuer, "t1"),
		IssuerKey: tenancy.IssuerKeyFor(controlAppIssuer),
		AT:        appauth.InternalThreadID(controlAppIssuer, "s1"),
		MJTI:      "mjti1",
		State:     runrecord.StateRunning,
	}); err != nil {
		t.Fatalf("runrecord.Put: %v", err)
	}
	client := f.clientWith(nil)
	bad := f.command(f.app, map[string]any{
		"target": map[string]any{"kind": "run", "id": "r1", "space": "spc_2"},
	})
	if _, err := applyControl(ctx, client, bad); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("mismatched run space code = %v, want InvalidArgument (err: %v)", connect.CodeOf(err), err)
	}
	if keys := appControlKeys(ctx, t, f.js); len(keys) != 0 {
		t.Fatalf("mismatched run target wrote %v", keys)
	}
	good := f.command(f.app, map[string]any{
		"target": map[string]any{"kind": "run", "id": "r1", "space": "spc_1"},
	})
	if res, err := applyControl(ctx, client, good); err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("matching run space = %v, %v; want applied", res, err)
	}
	want := appcontrols.StopKey(tenancy.KeyFor(controlAppIssuer, "t1"), "run", "r1", "", "")
	if keys := appControlKeys(ctx, t, f.js); len(keys) != 1 || keys[0] != want {
		t.Fatalf("keys = %v, want [%q]", keys, want)
	}
}

// TestThreadTargetOwnershipChecked proves the settings returned for a thread
// target must carry the command's issuer, tenant and raw thread id.
func TestThreadTargetOwnershipChecked(t *testing.T) {
	base := appauth.Settings{Iss: controlOtherIssuer, Tenant: "t1", Thread: "s1", Space: "spc_1"}
	cases := []struct {
		name     string
		settings appauth.Settings
	}{
		{"other issuer", func() appauth.Settings { s := base; s.Iss = controlAppIssuer; return s }()},
		{"other tenant", func() appauth.Settings { s := base; s.Tenant = "t2"; return s }()},
		{"other thread", func() appauth.Settings { s := base; s.Thread = "s2"; return s }()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := controlTestContext(t)
			key := threadSettingsKey(controlOtherIssuer, "t1", "s1")
			f := newControlAppFixture(t, controlAppOpts{
				withOtherApp: true,
				settings:     map[string]appauth.Settings{key: tc.settings},
			})
			raw := f.command(f.appB, map[string]any{
				"target": map[string]any{"kind": "thread", "id": "s1"},
			})
			if _, err := applyControl(ctx, f.clientWith(nil), raw); connect.CodeOf(err) != connect.CodeNotFound {
				t.Fatalf("code = %v, want NotFound (err: %v)", connect.CodeOf(err), err)
			}
			if keys := appControlKeys(ctx, t, f.js); len(keys) != 0 {
				t.Fatalf("mismatched settings wrote %v", keys)
			}
		})
	}
}

// TestRunTargetOwnershipChecked proves a run record returned for a run target
// must carry the command's tenant key and issuer key.
func TestRunTargetOwnershipChecked(t *testing.T) {
	tkA := tenancy.KeyFor(controlAppIssuer, "t1")
	tkB := tenancy.KeyFor(controlOtherIssuer, "t1")
	cases := []struct {
		name      string
		tenantKey string
		issuerKey string
	}{
		{"other tenant key", tkA.String(), tenancy.IssuerKeyFor(controlOtherIssuer).String()},
		{"other issuer key", tkB.String(), tenancy.IssuerKeyFor(controlAppIssuer).String()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := controlTestContext(t)
			f := newControlAppFixture(t, controlAppOpts{withOtherApp: true})
			if _, err := runrecord.Open(ctx, f.js); err != nil {
				t.Fatalf("runrecord.Open: %v", err)
			}
			kv, err := f.js.KeyValue(ctx, runrecord.BucketRuns)
			if err != nil {
				t.Fatalf("runs bucket: %v", err)
			}
			rawRecord, err := json.Marshal(map[string]any{
				"tenant_key": tc.tenantKey,
				"issuer_key": tc.issuerKey,
				"at":         appauth.InternalThreadID(controlOtherIssuer, "s1"),
				"mjti":       "mjti1",
				"state":      runrecord.StateRunning,
			})
			if err != nil {
				t.Fatalf("encode run record: %v", err)
			}
			runKey, err := runrecord.Key(tkB, "r1")
			if err != nil {
				t.Fatalf("runrecord.Key: %v", err)
			}
			if _, err := kv.Put(ctx, runKey, rawRecord); err != nil {
				t.Fatalf("put run record: %v", err)
			}
			raw := f.command(f.appB, map[string]any{
				"target": map[string]any{"kind": "run", "id": "r1"},
			})
			if _, err := applyControl(ctx, f.clientWith(nil), raw); connect.CodeOf(err) != connect.CodeNotFound {
				t.Fatalf("code = %v, want NotFound (err: %v)", connect.CodeOf(err), err)
			}
			if keys := appControlKeys(ctx, t, f.js); len(keys) != 0 {
				t.Fatalf("mismatched run record wrote %v", keys)
			}
		})
	}
}

func TestUnknownSpaceAccepted(t *testing.T) {
	f := newControlAppFixture(t, controlAppOpts{})
	ctx := controlTestContext(t)
	raw := f.command(f.app, map[string]any{
		"target": map[string]any{"kind": "space", "id": "spc_unknown"},
	})
	res, err := applyControl(ctx, f.clientWith(nil), raw)
	if err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("unknown space stop = %v, %v; want applied", res, err)
	}
	want := appcontrols.StopKey(tenancy.KeyFor(controlAppIssuer, "t1"), "space", "spc_unknown", "", "")
	keys := appControlKeys(ctx, t, f.js)
	if len(keys) != 1 || keys[0] != want {
		t.Fatalf("keys = %v, want %q", keys, want)
	}
}

func TestUnimplementedActions(t *testing.T) {
	f := newControlAppFixture(t, controlAppOpts{})
	ctx := controlTestContext(t)
	client := f.clientWith(nil)
	cases := []struct {
		action string
		target map[string]any
	}{
		{"shred", map[string]any{"kind": "thread", "id": "s1"}},
		{"erase_subject", map[string]any{"kind": "person", "person": "idn_person1"}},
		{"disconnect", map[string]any{"kind": "person", "person": "idn_person1", "connection_id": "con_01JFQ7Z8K3M9X2C4V6B8N0P1R3"}},
		{"offboard_tenant", map[string]any{"kind": "tenant"}},
	}
	for _, tc := range cases {
		raw := f.command(f.app, map[string]any{"action": tc.action, "target": tc.target, "reason": ""})
		if _, err := applyControl(ctx, client, raw); connect.CodeOf(err) != connect.CodeUnimplemented {
			t.Errorf("%s code = %v, want Unimplemented (err: %v)", tc.action, connect.CodeOf(err), err)
		}
	}
	if keys := appControlKeys(ctx, t, f.js); len(keys) != 0 {
		t.Fatalf("unimplemented actions wrote %v", keys)
	}
}
