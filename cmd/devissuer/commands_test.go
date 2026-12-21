package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1/agentruntimev1connect"
	"github.com/laenenai/agent-runtime/internal/apigw"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// signed posts body to path and decodes the signed object it answers with.
func signed(t *testing.T, srv *httptest.Server, path, body string) tokenResponse {
	t.Helper()
	status, raw := postJSON(t, srv, path, body)
	if status != http.StatusOK {
		t.Fatalf("POST %s status = %d: %s", path, status, raw)
	}
	var got tokenResponse
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("decode POST %s answer: %v", path, err)
	}
	if got.Token == "" || got.JTI == "" {
		t.Fatalf("POST %s answered no token or jti", path)
	}
	return got
}

// TestDevIssuerSignsWatchToken proves POST /watch signs an app-watch+jwt the
// registry verifies once, for the requested tenant and run, within 60 s.
func TestDevIssuerSignsWatchToken(t *testing.T) {
	t.Parallel()
	srv, cfg := startDevIssuer(t)
	reg := appTestRegistry(t, srv)

	got := signed(t, srv, "/watch", `{"tenant":"t1","run":"r1"}`)
	replay := authn.NewMemoryReplayCache()
	token, err := reg.VerifyWatch(context.Background(), got.Token, time.Now(), replay)
	if err != nil {
		t.Fatalf("VerifyWatch: %v", err)
	}
	if token.Iss != cfg.Issuer || token.Tenant != "t1" || token.Run != "r1" || token.JTI != got.JTI {
		t.Errorf("watch claims = %+v, want t1/r1 with jti %q", token, got.JTI)
	}
	if life := token.EXP - token.IAT; life != 60 {
		t.Errorf("watch lifetime = %ds, want 60", life)
	}
	if _, err := reg.VerifyWatch(context.Background(), got.Token, time.Now(), replay); err == nil {
		t.Error("the same watch token was accepted twice")
	}
	if again := signed(t, srv, "/watch", `{"tenant":"t1","run":"r1"}`); again.JTI == got.JTI {
		t.Error("two watch tokens share a jti")
	}
}

// TestDevIssuerSignsApproval proves POST /approval signs an app-approval+jwt
// with every claim the caller named and a 300 s life.
func TestDevIssuerSignsApproval(t *testing.T) {
	t.Parallel()
	srv, cfg := startDevIssuer(t)
	reg := appTestRegistry(t, srv)
	hash := "sha256:" + strings.Repeat("c", 64)

	got := signed(t, srv, "/approval", `{"tenant":"t1","thread":"s-1","mjti":"m1","run":"r1",
		"approval":"aw-1","action_hash":"`+hash+`","approver":"u1","decision":"approve","confirmation":"delete 7"}`)
	cmd, err := reg.VerifyApproval(context.Background(), got.Token, time.Now(), authn.NewMemoryReplayCache())
	if err != nil {
		t.Fatalf("VerifyApproval: %v", err)
	}
	want := appauth.ApprovalCommand{
		Iss: cfg.Issuer, Tenant: "t1", Thread: "s-1", MJTI: "m1", Run: "r1", Approval: "aw-1",
		ActionHash: hash, Approver: "u1", Decision: "approve", Confirmation: "delete 7",
		JTI: got.JTI, IAT: cmd.IAT, EXP: cmd.IAT + 300,
	}
	if cmd != want {
		t.Errorf("approval = %+v, want %+v", cmd, want)
	}
}

// TestDevIssuerSignsControl proves POST /control signs the two thread actions
// the CLI uses, each with a fresh, increasing seq.
func TestDevIssuerSignsControl(t *testing.T) {
	t.Parallel()
	srv, cfg := startDevIssuer(t)
	reg := appTestRegistry(t, srv)
	replay := authn.NewMemoryReplayCache()

	cancelCmd, err := reg.VerifyControl(context.Background(),
		signed(t, srv, "/control", `{"tenant":"t1","action":"cancel_run","thread":"s-1","mjti":"m1"}`).Token,
		time.Now(), replay)
	if err != nil {
		t.Fatalf("VerifyControl(cancel_run): %v", err)
	}
	if cancelCmd.Iss != cfg.Issuer || cancelCmd.Tenant != "t1" || cancelCmd.Action != "cancel_run" ||
		cancelCmd.Target != (appauth.ControlTarget{Kind: "thread", ID: "s-1", MJTI: "m1"}) {
		t.Errorf("cancel_run = %+v", cancelCmd)
	}
	time.Sleep(2 * time.Millisecond)
	endCmd, err := reg.VerifyControl(context.Background(),
		signed(t, srv, "/control", `{"tenant":"t1","action":"end_thread","thread":"s-1"}`).Token,
		time.Now(), replay)
	if err != nil {
		t.Fatalf("VerifyControl(end_thread): %v", err)
	}
	if endCmd.Action != "end_thread" || endCmd.Target != (appauth.ControlTarget{Kind: "thread", ID: "s-1"}) {
		t.Errorf("end_thread = %+v", endCmd)
	}
	if endCmd.Seq <= cancelCmd.Seq {
		t.Errorf("seq %d after %d, want it to increase", endCmd.Seq, cancelCmd.Seq)
	}
}

// TestDevIssuerRefusesBadCommandRequests proves the watch, approval and control
// endpoints validate what they would sign.
func TestDevIssuerRefusesBadCommandRequests(t *testing.T) {
	t.Parallel()
	srv, _ := startDevIssuer(t)
	hash := "sha256:" + strings.Repeat("c", 64)
	approval := func(field, value string) string {
		fields := map[string]string{
			"tenant": "t1", "thread": "s-1", "mjti": "m1", "run": "r1", "approval": "aw-1",
			"action_hash": hash, "approver": "u1", "decision": "approve", "confirmation": "",
		}
		fields[field] = value
		raw, _ := json.Marshal(fields)
		return string(raw)
	}
	cases := []struct{ path, body string }{
		{"/watch", `{"tenant":"t*","run":"r1"}`},
		{"/watch", `{"tenant":"t1","run":""}`},
		{"/watch", `{"tenant":"t1","run":"r1","exp":1}`},
		{"/approval", approval("decision", "maybe")},
		{"/approval", approval("action_hash", "sha256:xyz")},
		{"/approval", approval("mjti", "")},
		{"/approval", approval("thread", "a/b")},
		{"/approval", approval("confirmation", "dele\u200bte")},
		{"/approval", approval("approver", "u 1")},
		{"/control", `{"tenant":"t1","action":"stop","thread":"s-1"}`},
		{"/control", `{"tenant":"t1","action":"cancel_run","thread":"s-1"}`},
		{"/control", `{"tenant":"t1","action":"end_thread","thread":"s-1","mjti":"m1"}`},
		{"/control", `{"tenant":"t1","action":"end_thread","thread":""}`},
	}
	for _, tc := range cases {
		if status, raw := postJSON(t, srv, tc.path, tc.body); status != http.StatusBadRequest {
			t.Errorf("POST %s %s = %d: %s, want 400", tc.path, tc.body, status, raw)
		}
	}
}

// TestDevWatchTokenOpensRealWatchRun proves the token artctl chat asks for is
// one the real gateway accepts: WatchRun with the dev issuer's watch token, as
// a Bearer token and nothing else, streams the run to its end, and the same
// token is then refused as a replay.
func TestDevWatchTokenOpensRealWatchRun(t *testing.T) {
	srv, cfg := startDevIssuer(t)
	reg := appTestRegistry(t, srv)
	_, js := testenv.NATS(t)

	gw := httptest.NewServer(apigw.New(apigw.Config{
		DevAuth:      true,
		App:          reg,
		DeploymentID: cfg.DeploymentID,
		Replay:       authn.NewMemoryReplayCache(),
	}, js, nil))
	t.Cleanup(gw.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	records, err := runrecord.Open(ctx, js)
	if err != nil {
		t.Fatalf("runrecord.Open: %v", err)
	}
	tk := tenancy.KeyFor(cfg.Issuer, "dev")
	if err := records.Put(ctx, "r1", runrecord.Record{
		TenantKey: tk,
		IssuerKey: tenancy.IssuerKeyFor(cfg.Issuer),
		AT:        appauth.InternalThreadID(cfg.Issuer, "s-1"),
		MJTI:      "m1",
		Space:     "dev",
		State:     runrecord.StateRunning,
	}); err != nil {
		t.Fatalf("runrecord.Put: %v", err)
	}
	pub := events.NewPublisher(js)
	for _, typ := range []events.Type{events.RunStarted, events.RunFinished} {
		if err := pub.Publish(ctx, events.Event{TenantKey: tk, RunID: "r1", Type: typ, TS: time.Now().UTC()}); err != nil {
			t.Fatalf("publish %s: %v", typ, err)
		}
	}

	runs := agentruntimev1connect.NewRunServiceClient(gw.Client(), gw.URL)
	token := signed(t, srv, "/watch", `{"tenant":"dev","run":"r1"}`).Token
	watch := func() ([]string, error) {
		req := connect.NewRequest(&v1.WatchRunRequest{RunId: "r1"})
		req.Header().Set("Authorization", "Bearer "+token)
		stream, err := runs.WatchRun(ctx, req)
		if err != nil {
			return nil, err
		}
		defer func() { _ = stream.Close() }()
		var types []string
		for stream.Receive() {
			types = append(types, stream.Msg().GetType())
		}
		return types, stream.Err()
	}
	types, err := watch()
	if err != nil {
		t.Fatalf("WatchRun with the dev watch token: %v", err)
	}
	if len(types) != 2 || types[0] != "RUN_STARTED" || types[1] != "RUN_FINISHED" {
		t.Errorf("events = %v, want RUN_STARTED, RUN_FINISHED", types)
	}
	if _, err := watch(); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Errorf("replayed watch token: err = %v, want unauthenticated", err)
	}
}
