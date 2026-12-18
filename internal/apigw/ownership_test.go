package apigw

import (
	"context"
	"encoding/json"
	"errors"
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

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	v1connect "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1/agentruntimev1connect"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/appfake"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/authn/authtest"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// ownershipSender records how often a cross-issuer or absent-run request reached
// the Thread or Run handler. None of them may.
type ownershipSender struct {
	mu       sync.Mutex
	calls    int
	resolves int
}

func (s *ownershipSender) Call(context.Context, string, string, string, any, any) error {
	s.mu.Lock()
	s.calls++
	s.mu.Unlock()
	return nil
}

func (s *ownershipSender) ResolveAwakeable(context.Context, string, any) error {
	s.mu.Lock()
	s.resolves++
	s.mu.Unlock()
	return nil
}

func (s *ownershipSender) counts() (calls, resolves int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls, s.resolves
}

// withOwnershipToken attaches a bearer token to one request.
func withOwnershipToken[T any](req *connect.Request[T], raw string) *connect.Request[T] {
	req.Header().Set("Authorization", "Bearer "+raw)
	return req
}

// requireSameConnectError proves two refusals are indistinguishable: same code
// and same message.
func requireSameConnectError(t *testing.T, what string, got, want error) {
	t.Helper()
	if got == nil || want == nil {
		t.Fatalf("%s: got %v, want %v", what, got, want)
	}
	if gc, wc := connect.CodeOf(got), connect.CodeOf(want); gc != wc {
		t.Fatalf("%s: code = %v, want %v (err: %v)", what, gc, wc, got)
	}
	var ge, we *connect.Error
	if !errors.As(got, &ge) || !errors.As(want, &we) {
		t.Fatalf("%s: errors are not Connect errors: %T / %T", what, got, want)
	}
	if ge.Message() != we.Message() {
		t.Fatalf("%s: message = %q, want %q", what, ge.Message(), we.Message())
	}
}

// TestRunOwnershipAcrossIssuers proves a caller of issuer B with tenant t1 can
// never reach a run started by issuer A with the same tenant id: WatchRun,
// CancelRun, Approve and GetArtifact answer exactly as they do for a run that
// does not exist.
func TestRunOwnershipAcrossIssuers(t *testing.T) {
	t.Parallel()

	const (
		issuerA = "https://issuer-a.example"
		issuerB = "https://issuer-b.example"
		tenant  = "t1"
	)
	keyA := tenancy.KeyFor(issuerA, tenant)
	keyB := tenancy.KeyFor(issuerB, tenant)
	if keyA == keyB {
		t.Fatalf("two issuers for the same tenant share key %q", keyA)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)

	// A run started by issuer A's tenant t1.
	payload, err := json.Marshal(struct {
		User  string `json:"user"`
		Space string `json:"space"`
	}{User: "u1", Space: "sp1"})
	if err != nil {
		t.Fatalf("encode RUN_STARTED: %v", err)
	}
	if err := events.NewPublisher(js).Publish(ctx, events.Event{
		TenantKey: keyA,
		RunID:     "r1",
		Type:      events.RunStarted,
		Payload:   payload,
	}); err != nil {
		t.Fatalf("publish RUN_STARTED: %v", err)
	}

	// A gateway that trusts issuer B, and a caller token issued by it.
	issB, err := authtest.New()
	if err != nil {
		t.Fatalf("authtest.New: %v", err)
	}
	jwks, err := issB.JWKS()
	if err != nil {
		t.Fatalf("issuer B JWKS: %v", err)
	}
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwks)
	}))
	t.Cleanup(jwksSrv.Close)

	appB := appfake.Start(t, appfake.Options{Iss: issuerB, DeploymentID: "agent-runtime:test"})
	issuersPath := filepath.Join(t.TempDir(), "issuers.yaml")
	issuersDoc := fmt.Sprintf("deployment_id: agent-runtime:test\nissuers:\n  - iss: %s\n    name: app-b\n    jwks_url: %s\n    dev: true\n", issuerB, appB.JWKSURL())
	if err := os.WriteFile(issuersPath, []byte(issuersDoc), 0o600); err != nil {
		t.Fatalf("write issuers: %v", err)
	}
	reg, err := appauth.LoadIssuers(issuersPath, false)
	if err != nil {
		t.Fatalf("load issuers: %v", err)
	}
	sender := &ownershipSender{}
	srv := httptest.NewServer(New(Config{
		DevAuth:      true,
		JWKSURL:      jwksSrv.URL,
		Issuer:       issuerB,
		App:          reg,
		DeploymentID: "agent-runtime:test",
		Replay:       authn.NewMemoryReplayCache(),
		Keys:         testenv.Keys(t),
	}, js, sender))
	t.Cleanup(srv.Close)
	hc := srv.Client()
	runs := v1connect.NewRunServiceClient(hc, srv.URL)
	threads := v1connect.NewThreadServiceClient(hc, srv.URL)

	// token mints one fresh issuer B token per request, so a replay-cache
	// refusal cannot be mistaken for an ownership refusal.
	token := func() string {
		t.Helper()
		raw, err := issB.Mint(authn.RunClaims{
			Issuer:  issuerB,
			Subject: "u1",
			Tenant:  tenant,
			Space:   "sp1",
			Thread:  "th1",
			Label:   "internal",
			Roles:   []string{"member"},
		}, authtest.Options{})
		if err != nil {
			t.Fatalf("mint issuer B token: %v", err)
		}
		return raw
	}

	cancelRun := func(runID string) error {
		_, err := runs.CancelRun(ctx, withOwnershipToken(connect.NewRequest(&v1.CancelRunRequest{
			RunId: runID,
		}), token()))
		return err
	}
	actionHash, err := appauth.ActionHash("write_note", json.RawMessage(`{"title":"test"}`))
	if err != nil {
		t.Fatalf("ActionHash: %v", err)
	}
	approveSeq := 0
	approve := func(runID string) error {
		approveSeq++
		now := time.Now()
		raw := appB.SignApproval(map[string]any{
			"tenant": tenant, "thread": "th1", "mjti": "mjti1",
			"run": runID, "approval": "aw1", "action_hash": actionHash,
			"approver": "idn_approver_0000000000000001", "decision": "approve", "confirmation": "",
			"jti": fmt.Sprintf("cmd-own-%d-%d", now.UnixNano(), approveSeq),
			"iat": now.Unix(), "exp": now.Unix() + 300,
		})
		_, err := runs.Approve(ctx, connect.NewRequest(&v1.ApproveRequest{
			RunId:       runID,
			ApprovalId:  "aw1",
			Approved:    true,
			AppApproval: raw,
		}))
		return err
	}
	getArtifact := func(runID string) error {
		stream, err := threads.GetArtifact(ctx, withOwnershipToken(connect.NewRequest(&v1.GetArtifactRequest{
			ThreadId: "th1",
			RunId:    runID,
			Path:     "out/a.txt",
		}), token()))
		if err == nil {
			for stream.Receive() {
			}
			err = stream.Err()
		}
		return err
	}
	watchSeq := 0
	watchToken := func(runID string) string {
		watchSeq++
		now := time.Now()
		return appB.SignWatch(appauth.WatchToken{
			Iss:    issuerB,
			Tenant: tenant,
			Run:    runID,
			JTI:    fmt.Sprintf("watch-own-%d-%d", now.UnixNano(), watchSeq),
			IAT:    now.Unix(),
			EXP:    now.Unix() + 60,
		})
	}
	watchRun := func(runID string) error {
		stream, err := runs.WatchRun(ctx, withOwnershipToken(connect.NewRequest(&v1.WatchRunRequest{
			RunId: runID,
		}), watchToken(runID)))
		if err == nil {
			received := 0
			for stream.Receive() {
				received++
			}
			if received != 0 {
				return fmt.Errorf("WatchRun delivered %d events, want none", received)
			}
			err = stream.Err()
		}
		return err
	}

	// The canonical answer for an absent run is runNotFound.
	cancelMissing := cancelRun("r404")
	requireSameConnectError(t, "CancelRun absent", cancelMissing, runNotFound())
	requireSameConnectError(t, "Approve absent", approve("r404"), runNotFound())
	requireSameConnectError(t, "GetArtifact absent", getArtifact("r404"), runNotFound())

	// Every operation of issuer B on issuer A's run answers identically.
	requireSameConnectError(t, "WatchRun other issuer", watchRun("r1"), runNotFound())
	requireSameConnectError(t, "CancelRun other issuer", cancelRun("r1"), runNotFound())
	requireSameConnectError(t, "Approve other issuer", approve("r1"), runNotFound())
	requireSameConnectError(t, "GetArtifact other issuer", getArtifact("r1"), runNotFound())

	if calls, resolves := sender.counts(); calls != 0 || resolves != 0 {
		t.Errorf("issuer B reached the sender: calls=%d resolves=%d, want none", calls, resolves)
	}

	// Control: issuer B's own run with the same raw tenant is reachable, so the
	// refusals above come from the tenant key comparison.
	for _, typ := range []events.Type{events.RunStarted, events.RunFinished} {
		if err := events.NewPublisher(js).Publish(ctx, events.Event{TenantKey: keyB, RunID: "r2", Type: typ}); err != nil {
			t.Fatalf("publish %s for issuer B: %v", typ, err)
		}
	}
	records, err := runrecord.Open(ctx, js)
	if err != nil {
		t.Fatalf("runrecord.Open: %v", err)
	}
	if err := records.Put(ctx, "r2", runrecord.Record{
		TenantKey: keyB,
		IssuerKey: tenancy.IssuerKeyFor(issuerB),
		AT:        appauth.InternalThreadID(issuerB, "th1"),
		MJTI:      "mjti1",
		State:     runrecord.StateRunning,
	}); err != nil {
		t.Fatalf("runrecord.Put: %v", err)
	}
	own, err := runs.WatchRun(ctx, withOwnershipToken(connect.NewRequest(&v1.WatchRunRequest{RunId: "r2"}), watchToken("r2")))
	if err != nil {
		t.Fatalf("WatchRun own run: %v", err)
	}
	received := 0
	for own.Receive() {
		received++
	}
	if err := own.Err(); err != nil || received != 2 {
		t.Fatalf("WatchRun own run: %d events, err %v; want 2 and no error", received, err)
	}
	if err := cancelRun("r2"); err != nil {
		t.Fatalf("CancelRun own run: %v", err)
	}
	if calls, _ := sender.counts(); calls != 1 {
		t.Errorf("CancelRun own run reached the sender %d times, want once", calls)
	}
}

// TestRunTenantRefusesMalformedKey proves an event whose tenant_key is not a
// well-formed tenant key makes runTenant answer Internal, never a match.
func TestRunTenantRefusesMalformedKey(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	a := &api{js: js}

	cases := []string{
		"",
		"t1",
		"tn_XYZ",
		"tn_" + strings.Repeat("0", 31),
		tenancy.KeyFor("https://issuer-a.example", "t1").String() + "\n",
	}
	for i, bad := range cases {
		t.Run(fmt.Sprintf("case %d", i), func(t *testing.T) {
			runID := fmt.Sprintf("r%d", i+1)
			raw, err := json.Marshal(map[string]string{
				"tenant_key": bad,
				"run_id":     runID,
				"type":       "RUN_STARTED",
			})
			if err != nil {
				t.Fatalf("encode malformed event: %v", err)
			}
			if _, err := js.Publish(ctx, events.Subject(runID), raw); err != nil {
				t.Fatalf("publish malformed event: %v", err)
			}

			key, err := a.runTenant(ctx, runID)
			if err == nil {
				t.Fatalf("runTenant = %q, want an Internal error", key)
			}
			if code := connect.CodeOf(err); code != connect.CodeInternal {
				t.Fatalf("code = %v, want Internal (err: %v)", code, err)
			}
			if !key.IsZero() {
				t.Errorf("runTenant returned key %q alongside the error", key)
			}
		})
	}
}
