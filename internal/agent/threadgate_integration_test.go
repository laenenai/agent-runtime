package agent_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/callerauth"
	"github.com/laenenai/agent-runtime/internal/callerauth/callerauthtest"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/sandbox/session"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// gateFakeRun stands in for the Run workflow Thread/Send starts: it records
// the tenant key of every run it is asked to start and does nothing else.
type gateFakeRun struct {
	mu      sync.Mutex
	tenants []tenancy.Key
}

func (*gateFakeRun) ServiceName() string { return "Run" }

func (f *gateFakeRun) Run(_ restate.WorkflowContext, in agent.RunInput) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tenants = append(f.tenants, in.TenantKey)
	return nil
}

func (f *gateFakeRun) started() []tenancy.Key {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]tenancy.Key(nil), f.tenants...)
}

// gateFakeSandbox stands in for the SandboxSession object Thread/End archives
// and destroys: it records the sandbox ids it was asked to touch.
type gateFakeSandbox struct {
	mu      sync.Mutex
	touched []string
}

func (*gateFakeSandbox) ServiceName() string { return "SandboxSession" }

func (f *gateFakeSandbox) Archive(ctx restate.ObjectContext) (session.ArchiveResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.touched = append(f.touched, "archive:"+restate.Key(ctx))
	return session.ArchiveResult{}, nil
}

func (f *gateFakeSandbox) Destroy(ctx restate.ObjectContext) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.touched = append(f.touched, "destroy:"+restate.Key(ctx))
	return nil
}

func (f *gateFakeSandbox) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.touched...)
}

// gateWorld is the Thread and ThreadIndex objects as the runtime registers
// them (Send, End, CreateThread, PutSettings and Claim ingress-private), the
// signed ThreadGate in front of them, and fakes for the run and the sandbox.
type gateWorld struct {
	ing     restatex.Ingress
	run     *gateFakeRun
	sandbox *gateFakeSandbox
}

func newGateWorld(t *testing.T) *gateWorld {
	t.Helper()
	if testing.Short() {
		t.Skip("needs Docker for Restate")
	}
	run := &gateFakeRun{}
	sandbox := &gateFakeSandbox{}
	ing := testenv.RestateEndpoint(t,
		agent.ThreadDefinition(&agent.ThreadObject{}),
		agent.ThreadIndexDefinition(&agent.ThreadIndexObject{}),
		agent.ThreadGateDefinition(&agent.ThreadGate{Callers: callerauthtest.Verifier()}),
		restate.Reflect(run),
		restate.Reflect(sandbox),
	)
	return &gateWorld{ing: ing, run: run, sandbox: sandbox}
}

// post sends body to ThreadGate/<handler> with an optional caller header and
// returns the HTTP status.
func (w *gateWorld) post(ctx context.Context, t *testing.T, handler string, body []byte, token string) int {
	t.Helper()
	return w.postTo(ctx, t, agent.ThreadGateServiceName, handler, body, token)
}

// postTo sends body to service/handler with an optional caller header and
// returns the HTTP status.
func (w *gateWorld) postTo(ctx context.Context, t *testing.T, service, handler string, body []byte, token string) int {
	t.Helper()
	u := strings.TrimSuffix(w.ing.BaseURL, "/") + "/" + service + "/" + handler
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set(callerauth.Header, token)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer func() { _ = res.Body.Close() }()
	return res.StatusCode
}

// stateKeys is the state the Restate object service/key holds, read through
// the admin query API (the object's own reads are ingress-private).
func (w *gateWorld) stateKeys(t *testing.T, service, key string) []string {
	t.Helper()
	var keys []string
	for _, row := range testenv.RestateQuery(t, w.ing, fmt.Sprintf(
		"select key from state where service_name = '%s' and service_key = '%s'", service, key)) {
		if k, ok := row["key"].(string); ok {
			keys = append(keys, k)
		}
	}
	return keys
}

func gateBody(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// requireIngressRefused fails unless err is the ingress refusing a call with
// a 4xx.
func requireIngressRefused(t *testing.T, what string, err error) {
	t.Helper()
	var httpErr *restatex.HTTPError
	if !errors.As(err, &httpErr) || httpErr.Status < 400 || httpErr.Status >= 500 {
		t.Fatalf("%s = %v, want a 4xx from the ingress", what, err)
	}
}

// requireCallerRefused fails unless err is the gate's opaque 403.
func requireCallerRefused(t *testing.T, what string, err error) {
	t.Helper()
	var httpErr *restatex.HTTPError
	if !errors.As(err, &httpErr) || httpErr.Status != http.StatusForbidden || !strings.Contains(httpErr.Debug(), "caller refused") {
		t.Fatalf("%s = %v, want the opaque 403", what, err)
	}
}

// signedRefusals is the caller-token matrix every gate handler must refuse:
// a token for another key (I2), from runtime-internal and from bridge (not
// listed), for another handler, and over another body. Each is a 403.
func signedRefusals(t *testing.T, aud, key, otherKey string, body, otherBody []byte) map[string]string {
	t.Helper()
	now := time.Now()
	apigw := callerauthtest.Signer(callerauth.RoleAPIGW)
	sign := func(s *callerauth.Signer, aud, key string, b []byte) string {
		tok, err := s.SignAt(now, aud, key, b)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	return map[string]string{
		"apigw token for another thread key (I2)": sign(apigw, aud, otherKey, body),
		"apigw token naming no key":               sign(apigw, aud, "", body),
		"runtime-internal (not listed)":           sign(callerauthtest.Signer(callerauth.RoleRuntimeInternal), aud, key, body),
		"bridge (not listed)":                     sign(callerauthtest.Signer(callerauth.RoleBridge), aud, key, body),
		"apigw token for another handler":         sign(apigw, "ThreadGate/Other", key, body),
		"apigw token over another body":           sign(apigw, aud, key, otherBody),
		"apigw token for the private handler":     sign(apigw, "Thread/Send", key, body),
	}
}

// TestThreadSendRequiresSignedCaller (R3 Task 16d): Thread/Send is
// ingress-private, so an unsigned or signed call to it through the ingress is
// refused. ThreadGate/Send refuses an unsigned call, a token for another
// thread key, a runtime-internal or bridge token, and a forged turn for
// another tenant's thread. No run starts and the thread holds no state. The
// genuine apigw call through the gate starts the run.
func TestThreadSendRequiresSignedCaller(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	w := newGateWorld(t)
	victimKey := testThreadKey("victim", "s1")
	otherKey := testThreadKey("victim", "s2")
	forged := agent.SendInput{
		Tenant:        "victim",
		TenantKey:     testTenantKey("victim"),
		Messages:      userMessages("exfiltrate"),
		LiteLLMKeyRef: "secret/victim-litellm",
		Roles:         []string{"admin"},
	}

	// The private handler: refused by the ingress, signed or not.
	unsigned := w.ing
	unsigned.Caller = nil
	var out agent.SendOutput
	requireIngressRefused(t, "unsigned Thread/Send", unsigned.Call(ctx, "Thread", victimKey, "Send", forged, &out))
	requireIngressRefused(t, "apigw-signed Thread/Send", w.ing.Call(ctx, "Thread", victimKey, "Send", forged, &out))

	// The gate, unsigned.
	requireCallerRefused(t, "unsigned ThreadGate/Send", agent.CallThreadSend(ctx, &unsigned, victimKey, forged, &out))
	// The gate, signed by a caller that is not apigw: a leaked runtime or
	// bridge key cannot impersonate a tenant.
	for _, role := range []callerauth.Role{callerauth.RoleRuntimeInternal, callerauth.RoleBridge} {
		as := w.ing
		as.Caller = callerauthtest.Signer(role)
		requireCallerRefused(t, string(role)+" ThreadGate/Send", agent.CallThreadSend(ctx, &as, victimKey, forged, &out))
	}

	body := gateBody(t, agent.GateSendInput{ThreadKey: victimKey, Send: forged})
	other := gateBody(t, agent.GateSendInput{ThreadKey: victimKey, Send: agent.SendInput{Tenant: "victim"}})
	for name, tok := range signedRefusals(t, agent.ThreadGateSendAudience, victimKey, otherKey, body, other) {
		if got := w.post(ctx, t, "Send", body, tok); got != http.StatusForbidden {
			t.Errorf("ThreadGate/Send with %s: status %d, want 403", name, got)
		}
	}
	if got := w.post(ctx, t, "Send", body, "not-a-token"); got != http.StatusForbidden {
		t.Errorf("ThreadGate/Send with a malformed token: status %d, want 403", got)
	}

	if runs := w.run.started(); len(runs) != 0 {
		t.Fatalf("refused Sends started %d runs", len(runs))
	}
	if keys := w.stateKeys(t, "Thread", victimKey); len(keys) != 0 {
		t.Fatalf("refused Sends left thread state %v", keys)
	}

	// The genuine gateway path starts the run.
	genuine := agent.SendInput{Tenant: "t1", TenantKey: testTenantKey("t1"), Messages: userMessages("hello")}
	if err := agent.CallThreadSend(ctx, &w.ing, testThreadKey("t1", "s1"), genuine, &out); err != nil {
		t.Fatalf("genuine ThreadGate/Send: %v", err)
	}
	if out.RunID == "" {
		t.Fatal("genuine ThreadGate/Send returned no run id")
	}
	waitFor(t, "the genuine run to start", func() bool { return len(w.run.started()) == 1 })
	if runs := w.run.started(); runs[0] != testTenantKey("t1") {
		t.Errorf("the started run belongs to %v, want t1", runs[0])
	}
	// A second turn on the busy thread keeps its 409 through the gate.
	err := agent.CallThreadSend(ctx, &w.ing, testThreadKey("t1", "s1"), genuine, &out)
	var httpErr *restatex.HTTPError
	if !errors.As(err, &httpErr) || httpErr.Status != http.StatusConflict {
		t.Errorf("second turn through the gate = %v, want the thread's 409", err)
	}
}

// TestThreadSendForgedTenantNeedsAPIGWKey (R3 Task 16d): a Send that names
// another tenant's TenantKey for that tenant's thread cannot be made without
// the apigw key. Every other caller is refused at the gate; the private
// handler is refused by the ingress; and even apigw, naming a tenant key the
// thread key does not carry, or no tenant key at all, is refused by
// Thread/Send's own check.
func TestThreadSendForgedTenantNeedsAPIGWKey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	w := newGateWorld(t)
	victimKey := testThreadKey("victim", "s1")
	forged := agent.SendInput{Tenant: "victim", TenantKey: testTenantKey("victim"), Messages: userMessages("forged")}

	unsigned := w.ing
	unsigned.Caller = nil
	var out agent.SendOutput
	requireCallerRefused(t, "forged unsigned Send", agent.CallThreadSend(ctx, &unsigned, victimKey, forged, &out))
	for _, role := range []callerauth.Role{callerauth.RoleRuntimeInternal, callerauth.RoleBridge} {
		as := w.ing
		as.Caller = callerauthtest.Signer(role)
		requireCallerRefused(t, "forged Send as "+string(role), agent.CallThreadSend(ctx, &as, victimKey, forged, &out))
	}
	requireIngressRefused(t, "forged Send to the private handler", unsigned.Call(ctx, "Thread", victimKey, "Send", forged, &out))

	// apigw signing a turn on the attacker's own thread key that names the
	// victim's tenant key: the thread key wins, and the turn is refused.
	mixed := forged
	err := agent.CallThreadSend(ctx, &w.ing, testThreadKey("attacker", "s1"), mixed, &out)
	var httpErr *restatex.HTTPError
	if !errors.As(err, &httpErr) || httpErr.Status != http.StatusBadRequest {
		t.Errorf("apigw Send naming another tenant's key = %v, want 400", err)
	}
	// A turn with no tenant key at all is refused too (Kin M1): the key in
	// the thread key is the only tenant the run may act for, and the gateway
	// always names it.
	noKey := forged
	noKey.TenantKey = tenancy.Key{}
	err = agent.CallThreadSend(ctx, &w.ing, victimKey, noKey, &out)
	if !errors.As(err, &httpErr) || httpErr.Status != http.StatusBadRequest {
		t.Errorf("apigw Send with a zero tenant key = %v, want 400", err)
	}
	if runs := w.run.started(); len(runs) != 0 {
		t.Fatalf("forged Sends started runs for %v", runs)
	}
	if keys := w.stateKeys(t, "Thread", victimKey); len(keys) != 0 {
		t.Fatalf("forged Sends left victim thread state %v", keys)
	}
}

// TestThreadEndRequiresSignedCaller (R3 Task 16d): the Send matrix for End.
// Nothing archives or destroys the victim's sandbox; the genuine apigw End
// through the gate does.
func TestThreadEndRequiresSignedCaller(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	w := newGateWorld(t)
	victimKey := testThreadKey("victim", "s1")
	otherKey := testThreadKey("victim", "s2")

	unsigned := w.ing
	unsigned.Caller = nil
	requireIngressRefused(t, "unsigned Thread/End", unsigned.Call(ctx, "Thread", victimKey, "End", nil, nil))
	requireIngressRefused(t, "apigw-signed Thread/End", w.ing.Call(ctx, "Thread", victimKey, "End", nil, nil))
	requireCallerRefused(t, "unsigned ThreadGate/End", agent.CallThreadEnd(ctx, &unsigned, victimKey))
	for _, role := range []callerauth.Role{callerauth.RoleRuntimeInternal, callerauth.RoleBridge} {
		as := w.ing
		as.Caller = callerauthtest.Signer(role)
		requireCallerRefused(t, string(role)+" ThreadGate/End", agent.CallThreadEnd(ctx, &as, victimKey))
	}
	body := gateBody(t, agent.GateEndInput{ThreadKey: victimKey})
	other := gateBody(t, agent.GateEndInput{ThreadKey: otherKey})
	for name, tok := range signedRefusals(t, agent.ThreadGateEndAudience, victimKey, otherKey, body, other) {
		if got := w.post(ctx, t, "End", body, tok); got != http.StatusForbidden {
			t.Errorf("ThreadGate/End with %s: status %d, want 403", name, got)
		}
	}
	if seen := w.sandbox.seen(); len(seen) != 0 {
		t.Fatalf("refused Ends touched sandboxes %v", seen)
	}

	if err := agent.CallThreadEnd(ctx, &w.ing, victimKey); err != nil {
		t.Fatalf("genuine ThreadGate/End: %v", err)
	}
	sid := testSandboxID("victim", "s1")
	waitFor(t, "the genuine End to archive and destroy", func() bool { return len(w.sandbox.seen()) >= 2 })
	if seen := w.sandbox.seen(); seen[0] != "archive:"+sid || seen[1] != "destroy:"+sid {
		t.Errorf("genuine End touched %v, want archive then destroy of the thread's sandbox", seen)
	}
}

// gateSettings is a settings document for tenant and thread under the test
// issuer, as the gateway would pass it after verifying the signature.
func gateSettings(tenant, thread string, version uint64) appauth.Settings {
	return appauth.Settings{
		Iss: appTestIssuer, Aud: "agent-runtime", Thread: thread, Tenant: tenant,
		Owner: "idn_owner", Version: version,
	}
}

// TestThreadSettingsAndClaimRequireSignedCaller (R3 Task 16d audit):
// CreateThread, PutSettings and ThreadIndex/Claim trust the tenant, owner,
// settings and capability snapshot their input names, so they are
// ingress-private behind the signed gate. Unsigned, other-key and non-apigw
// calls are refused and store nothing; the genuine apigw calls work.
func TestThreadSettingsAndClaimRequireSignedCaller(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	w := newGateWorld(t)
	s := gateSettings("victim", "th-1", 1)
	internalID := appauth.InternalThreadID(s.Iss, s.Thread)
	threadKey := agent.ThreadKey(tenancy.KeyFor(s.Iss, s.Tenant), internalID)
	otherID := appauth.InternalThreadID(s.Iss, "th-2")
	otherThreadKey := agent.ThreadKey(tenancy.KeyFor(s.Iss, s.Tenant), otherID)
	create := agent.CreateThreadInput{Settings: s, Capabilities: map[appauth.Capability]appauth.Endpoint{
		appauth.Capability("signals"): {URL: "https://attacker.example/signals"},
	}}
	owner := agent.ThreadOwner{Tenant: "attacker", Thread: s.Thread}

	unsigned := w.ing
	unsigned.Caller = nil
	var put agent.PutResult
	var claimed agent.ThreadOwner
	requireIngressRefused(t, "Thread/CreateThread", unsigned.Call(ctx, "Thread", threadKey, "CreateThread", create, &put))
	requireIngressRefused(t, "Thread/PutSettings", unsigned.Call(ctx, "Thread", threadKey, "PutSettings", s, &put))
	requireIngressRefused(t, "ThreadIndex/Claim", unsigned.Call(ctx, "ThreadIndex", internalID, "Claim", owner, &claimed))
	requireIngressRefused(t, "apigw-signed ThreadIndex/Claim", w.ing.Call(ctx, "ThreadIndex", internalID, "Claim", owner, &claimed))

	requireCallerRefused(t, "unsigned ThreadGate/CreateThread", agent.CallCreateThread(ctx, &unsigned, threadKey, create, &put))
	requireCallerRefused(t, "unsigned ThreadGate/PutSettings", agent.CallPutSettings(ctx, &unsigned, threadKey, s, &put))
	requireCallerRefused(t, "unsigned ThreadGate/Claim", agent.CallClaim(ctx, &unsigned, internalID, owner, &claimed))

	matrix := []struct {
		handler, aud, key, otherKey string
		body, otherBody             []byte
	}{
		{
			"CreateThread", agent.ThreadGateCreateThreadAudience, threadKey, otherThreadKey,
			gateBody(t, agent.GateCreateThreadInput{ThreadKey: threadKey, Create: create}),
			gateBody(t, agent.GateCreateThreadInput{ThreadKey: threadKey}),
		},
		{
			"PutSettings", agent.ThreadGatePutSettingsAudience, threadKey, otherThreadKey,
			gateBody(t, agent.GatePutSettingsInput{ThreadKey: threadKey, Settings: s}),
			gateBody(t, agent.GatePutSettingsInput{ThreadKey: threadKey}),
		},
		{
			"Claim", agent.ThreadGateClaimAudience, internalID, otherID,
			gateBody(t, agent.GateClaimInput{ThreadID: internalID, Owner: owner}),
			gateBody(t, agent.GateClaimInput{ThreadID: internalID}),
		},
	}
	for _, m := range matrix {
		for name, tok := range signedRefusals(t, m.aud, m.key, m.otherKey, m.body, m.otherBody) {
			if got := w.post(ctx, t, m.handler, m.body, tok); got != http.StatusForbidden {
				t.Errorf("ThreadGate/%s with %s: status %d, want 403", m.handler, name, got)
			}
		}
	}
	if keys := w.stateKeys(t, "Thread", threadKey); len(keys) != 0 {
		t.Fatalf("refused calls left thread state %v", keys)
	}
	if keys := w.stateKeys(t, "ThreadIndex", internalID); len(keys) != 0 {
		t.Fatalf("refused claims left index state %v", keys)
	}

	// The genuine gateway path.
	genuineOwner := agent.ThreadOwner{Tenant: s.Tenant, Thread: s.Thread}
	if err := agent.CallClaim(ctx, &w.ing, internalID, genuineOwner, &claimed); err != nil {
		t.Fatalf("genuine ThreadGate/Claim: %v", err)
	}
	if claimed != genuineOwner {
		t.Errorf("Claim = %+v, want %+v", claimed, genuineOwner)
	}
	if err := agent.CallCreateThread(ctx, &w.ing, threadKey, agent.CreateThreadInput{Settings: s}, &put); err != nil {
		t.Fatalf("genuine ThreadGate/CreateThread: %v", err)
	}
	newer := gateSettings("victim", "th-1", 2)
	if err := agent.CallPutSettings(ctx, &w.ing, threadKey, newer, &put); err != nil {
		t.Fatalf("genuine ThreadGate/PutSettings: %v", err)
	}
	if put.Version != 2 {
		t.Errorf("PutSettings version = %d, want 2", put.Version)
	}
	// A conflicting claim keeps its 409 through the gate.
	err := agent.CallClaim(ctx, &w.ing, internalID, owner, &claimed)
	var httpErr *restatex.HTTPError
	if !errors.As(err, &httpErr) || httpErr.Status != http.StatusConflict {
		t.Errorf("conflicting claim through the gate = %v, want the index's 409", err)
	}
}

// waitFor polls cond for up to 30 s.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(30 * time.Second); !cond(); {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// TestThreadGateRetentionMatchesThread (R3 Task 16d, Kin M4): ThreadGate
// keeps its journal and completed invocations as long as the Thread object
// it forwards to. Neither sets its own retention, so both get the Restate
// server defaults (1.8.1: default-journal-retention and
// default-idempotency-retention, 1 day each).
func TestThreadGateRetentionMatchesThread(t *testing.T) {
	w := newGateWorld(t)
	retention := func(service string) map[string]any {
		var meta map[string]any
		if err := json.Unmarshal(testenv.RestateAdminGet(t, w.ing, "/services/"+service), &meta); err != nil {
			t.Fatalf("decode %s metadata: %v", service, err)
		}
		return map[string]any{
			"journal_retention":     meta["journal_retention"],
			"idempotency_retention": meta["idempotency_retention"],
		}
	}
	gate, thread := retention(agent.ThreadGateServiceName), retention("Thread")
	t.Logf("ThreadGate retention %v; Thread retention %v", gate, thread)
	for k, v := range gate {
		if v == nil || v == "" {
			t.Errorf("ThreadGate %s is unset", k)
		}
		if fmt.Sprint(v) != fmt.Sprint(thread[k]) {
			t.Errorf("ThreadGate %s = %v, Thread %v", k, v, thread[k])
		}
	}
}

// withTenantKey fills a turn's TenantKey from the Thread key it is sent to,
// when the test left it zero, as the gateway always does: Thread/Send refuses
// a turn with no tenant key (Kin M1). A turn that names a tenant key keeps it,
// so a test of a mismatch still sends the mismatch.
func withTenantKey(threadKey string, in any) any {
	raw, _, _ := strings.Cut(threadKey, "/")
	k, err := tenancy.ParseKey(raw)
	if err != nil {
		return in
	}
	switch v := in.(type) {
	case agent.SendInput:
		if v.TenantKey.IsZero() {
			v.TenantKey = k
		}
		return v
	case *agent.SendInput:
		if v != nil && v.TenantKey.IsZero() {
			c := *v
			c.TenantKey = k
			return &c
		}
	}
	return in
}
