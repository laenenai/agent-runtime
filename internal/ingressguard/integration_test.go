package ingressguard_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/callerauth"
	"github.com/laenenai/agent-runtime/internal/ingressguard"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// guardProbe is a test-only object whose Wait invocation waits two minutes,
// after registering one awakeable only to learn how its ids are shaped.
type guardProbe struct{}

func (guardProbe) ServiceName() string { return "GuardProbe" }

type guardProbeIDs struct {
	Awakeable string `json:"awakeable"`
}

func (guardProbe) Wait(ctx restate.ObjectContext) error {
	aw := restate.Awakeable[[]byte](ctx, restate.WithBinary)
	restate.Set(ctx, "ids", guardProbeIDs{Awakeable: aw.Id()})
	return restate.Sleep(ctx, 2*time.Minute)
}

func (guardProbe) IDs(ctx restate.ObjectSharedContext) (guardProbeIDs, error) {
	return restate.Get[guardProbeIDs](ctx, "ids")
}

// guardProbeGate is a test-only signed gate: an unkeyed service that
// requires a caller token for GuardProbeGate/Hello at admission, as every
// production gate does.
type guardProbeGate struct{ v *callerauth.Verifier }

func (*guardProbeGate) ServiceName() string { return "GuardProbeGate" }

func (g *guardProbeGate) Hello(ctx restate.Context, name string) (string, error) {
	if err := callerauth.Require(ctx, g.v, "GuardProbeGate/Hello", ""); err != nil {
		return "", err
	}
	return "hello " + name, nil
}

// cancelAwakeableID is the awakeable-shaped id for signal index 1 (the
// invocation's built-in cancel signal) of the invocation whose own awakeable
// id is own, built as internal/sandbox/session's probe builds it.
func cancelAwakeableID(t *testing.T, own string) string {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(own, "sign_1"))
	if err != nil || len(raw) < 4 {
		t.Fatalf("unexpected awakeable id shape (%d bytes)", len(raw))
	}
	b := append([]byte{}, raw[:len(raw)-4]...)
	b = binary.BigEndian.AppendUint32(b, 1)
	return "sign_1" + base64.RawURLEncoding.EncodeToString(b)
}

// TestGuardBlocksIndex1CancelAgainstRealRestate (R3 Task 16h): against real
// Restate 1.8.1, the index-1 awakeable resolve and reject (which cancel any
// invocation whose id is known, TestKnownPlatformBehaviourAwakeableIndex1Cancels)
// sent through the guard are refused and the target invocation keeps running,
// while a genuine signed gate call through the guard works and an unsigned
// one reaches the gate and is refused there. As a control, the same forged
// request sent straight to the ingress does cancel the invocation.
func TestGuardBlocksIndex1CancelAgainstRealRestate(t *testing.T) {
	if testing.Short() {
		t.Skip("needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	signer, err := callerauth.NewEphemeralSigner(callerauth.RoleAPIGW, "guard-probe")
	if err != nil {
		t.Fatal(err)
	}
	reg, err := callerauth.RegistryFor(map[callerauth.Role][]string{callerauth.RoleAPIGW: {"GuardProbeGate/Hello"}}, signer)
	if err != nil {
		t.Fatal(err)
	}
	gate := &guardProbeGate{v: &callerauth.Verifier{Registry: reg, Replay: callerauth.NewMemoryReplay()}}
	direct := testenv.RestateEndpoint(t, restate.Reflect(guardProbe{}), restate.Reflect(gate))

	g, err := ingressguard.New(ingressguard.Config{
		Upstream: direct.BaseURL,
		Routes:   []string{"GuardProbeGate/Hello"},
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("ingressguard.New: %v", err)
	}
	guardSrv := httptest.NewServer(g)
	t.Cleanup(guardSrv.Close)
	guarded := &restatex.Ingress{BaseURL: guardSrv.URL, Caller: signer}

	// Setup through the direct ingress (tests only): start a waiting
	// invocation and learn its awakeable id shape.
	waiting := func(key string) (invocation, cancelID string) {
		t.Helper()
		var sent struct {
			InvocationID string `json:"invocationId"`
		}
		if err := direct.Send(ctx, "GuardProbe", key, "Wait", nil, &sent); err != nil {
			t.Fatalf("send Wait: %v", err)
		}
		var ids guardProbeIDs
		for i := 0; i < 300 && ids.Awakeable == ""; i++ {
			_ = direct.Call(ctx, "GuardProbe", key, "IDs", nil, &ids)
			time.Sleep(50 * time.Millisecond)
		}
		if ids.Awakeable == "" {
			t.Fatal("the waiting invocation never registered its awakeable")
		}
		return sent.InvocationID, cancelAwakeableID(t, ids.Awakeable)
	}
	status := func(invocation string) (string, string) {
		t.Helper()
		rows := testenv.RestateQuery(t, direct, "SELECT status, completion_failure FROM sys_invocation WHERE id = '"+invocation+"'")
		if len(rows) != 1 {
			return "", ""
		}
		s, _ := rows[0]["status"].(string)
		return s, fmt.Sprint(rows[0]["completion_failure"])
	}
	forge := func(base, id, verb string) int {
		t.Helper()
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, base+"/restate/awakeables/"+url.PathEscape(id)+"/"+verb, strings.NewReader(`"forged"`))
		req.Header.Set("Content-Type", "application/json")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("forged %s: %v", verb, err)
		}
		_ = res.Body.Close()
		return res.StatusCode
	}

	inv, cancelID := waiting("target")
	for _, verb := range []string{"resolve", "reject"} {
		if code := forge(guardSrv.URL, cancelID, verb); code != http.StatusForbidden {
			t.Errorf("index-1 %s through the guard = %d, want 403", verb, code)
		}
	}
	time.Sleep(time.Second)
	if s, failure := status(inv); s == "completed" || s == "" {
		t.Fatalf("after the guarded index-1 requests the invocation is %q (%s), want still running", s, failure)
	}

	// A genuine gate call through the guard works; an unsigned one reaches
	// the gate and is refused there.
	var out string
	if err := guarded.Call(ctx, "GuardProbeGate", "", "Hello", "kin", &out); err != nil || out != "hello kin" {
		t.Fatalf("signed gate call through the guard = %q, %v", out, err)
	}
	unsigned := &restatex.Ingress{BaseURL: guardSrv.URL}
	var herr *restatex.HTTPError
	if err := unsigned.Call(ctx, "GuardProbeGate", "", "Hello", "kin", &out); !asHTTPError(err, &herr) || herr.Status != http.StatusForbidden {
		t.Fatalf("unsigned gate call through the guard = %v, want the gate's 403", err)
	}
	// The probe object's own handlers are not routes.
	if err := guarded.Call(ctx, "GuardProbe", "target", "IDs", nil, nil); !asHTTPError(err, &herr) || herr.Status != http.StatusForbidden {
		t.Fatalf("a non-route handler through the guard = %v, want 403", err)
	}
	if s, _ := status(inv); s == "completed" || s == "" {
		t.Fatalf("the target invocation is %q, want still running", s)
	}

	// Control: the same forged index-1 resolve straight to the ingress
	// cancels the invocation, so the guarded request above was a real attack.
	if code := forge(direct.BaseURL, cancelID, "resolve"); code >= 300 {
		t.Logf("direct index-1 resolve answered %d", code)
	}
	deadline := time.Now().Add(15 * time.Second)
	s, failure := status(inv)
	for time.Now().Before(deadline) && s != "completed" {
		time.Sleep(200 * time.Millisecond)
		s, failure = status(inv)
	}
	if s != "completed" || !strings.Contains(strings.ToLower(failure), "cancel") {
		t.Fatalf("control: a direct index-1 resolve left the invocation %q (%s); the platform changed, revisit the guard's rationale", s, failure)
	}
}

// TestCallerTokenJournaled (R3 Task 16h, a finding for the report): does
// Restate 1.8.1 keep the X-Internal-Caller header after admission? It sends
// one signed gate call through the guard and looks for the token in the
// invocation's journal and invocation rows. It reports what it finds and
// asserts only that the gate call worked.
func TestCallerTokenJournaled(t *testing.T) {
	if testing.Short() {
		t.Skip("needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	signer, err := callerauth.NewEphemeralSigner(callerauth.RoleAPIGW, "guard-probe")
	if err != nil {
		t.Fatal(err)
	}
	reg, err := callerauth.RegistryFor(map[callerauth.Role][]string{callerauth.RoleAPIGW: {"GuardProbeGate/Hello"}}, signer)
	if err != nil {
		t.Fatal(err)
	}
	gate := &guardProbeGate{v: &callerauth.Verifier{Registry: reg, Replay: callerauth.NewMemoryReplay()}}
	direct := testenv.RestateEndpoint(t, restate.Reflect(gate))
	g, err := ingressguard.New(ingressguard.Config{Upstream: direct.BaseURL, Routes: []string{"GuardProbeGate/Hello"}, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	guardSrv := httptest.NewServer(g)
	t.Cleanup(guardSrv.Close)

	body := []byte(`"kin"`)
	token, err := signer.Sign("GuardProbeGate/Hello", "", body)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, guardSrv.URL+"/GuardProbeGate/Hello/send", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(callerauth.Header, token)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var sent struct {
		InvocationID string `json:"invocationId"`
	}
	raw, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusAccepted && res.StatusCode != http.StatusOK {
		t.Fatalf("send through the guard = %d", res.StatusCode)
	}
	if err := jsonUnmarshal(raw, &sent); err != nil || sent.InvocationID == "" {
		t.Fatalf("send answer has no invocation id: %v", err)
	}
	var st string
	for i := 0; i < 100 && st != "completed"; i++ {
		rows := testenv.RestateQuery(t, direct, "SELECT status FROM sys_invocation WHERE id = '"+sent.InvocationID+"'")
		if len(rows) == 1 {
			st, _ = rows[0]["status"].(string)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if st != "completed" {
		t.Fatalf("gate invocation status %q, want completed", st)
	}
	journal := testenv.RestateQuery(t, direct, "SELECT * FROM sys_journal WHERE id = '"+sent.InvocationID+"'")
	inv := testenv.RestateQuery(t, direct, "SELECT * FROM sys_invocation WHERE id = '"+sent.InvocationID+"'")
	in := func(rows []map[string]any) bool { return strings.Contains(fmt.Sprint(rows), token) }
	var holding []string
	for _, row := range journal {
		if strings.Contains(fmt.Sprint(row), token) {
			holding = append(holding, fmt.Sprint(row["entry_type"]))
		}
	}
	t.Logf("caller token present after completion: sys_journal=%v (entry types %v of %d entries), sys_invocation=%v",
		in(journal), holding, len(journal), in(inv))
}

func asHTTPError(err error, target **restatex.HTTPError) bool { return errors.As(err, target) }

func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }
