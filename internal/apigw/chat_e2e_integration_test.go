package apigw_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	threadsv1connect "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/threads/v1/v1connect"
	"github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1/agentruntimev1connect"
	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/apigw"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/appfake"
	"github.com/laenenai/agent-runtime/internal/cli/chat"
	"github.com/laenenai/agent-runtime/internal/labels"
)

// chatE2EIssuer stands in for cmd/devissuer in front of the fake app: it
// serves the dev issuer's endpoints the chat calls and signs each object with
// the fake app's key, so the real gateway verifies them against the fake's
// JWKS. It records which endpoints were asked.
type chatE2EIssuer struct {
	app  *appfake.App
	jtis atomic.Int64
	mu   sync.Mutex
	hits map[string]int
}

func (i *chatE2EIssuer) jti(kind string) string {
	return fmt.Sprintf("%s_chat_%d_%d", kind, time.Now().UnixNano(), i.jtis.Add(1))
}

func (i *chatE2EIssuer) asked(path string) int {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.hits[path]
}

func (i *chatE2EIssuer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	i.mu.Lock()
	i.hits[r.URL.Path]++
	i.mu.Unlock()
	var req map[string]any
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	str := func(k string) string { s, _ := req[k].(string); return s }
	now := time.Now()
	answer := func(token, jti string) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"token": token, "jti": jti, "expires_in": 60})
	}
	switch r.URL.Path {
	case "/settings":
		s := e2eSettings(1, labels.Label{Level: "internal"}, 5)
		s.Thread, s.Tenant, s.Space, s.Owner = str("thread"), str("tenant"), str("space"), str("owner")
		s.ApprovalWaitSeconds, s.ApprovalHoldSeconds = 60, 0
		raw := i.app.SignSettings(s)
		i.app.SetSettings(s.Thread, raw)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"settings": raw, "settings_version": 1})
	case "/message":
		jti := i.jti("mjti")
		answer(i.app.SignMessage(appauth.MessageToken{
			Iss: e2eIss, Sub: str("user"), Tenant: str("tenant"), Thread: str("thread"),
			SettingsVersion: 1, Inputs: str("inputs"), Messages: str("messages"), Outputs: str("outputs"),
			JTI: jti, IAT: now.Unix(), EXP: now.Unix() + 900,
		}), jti)
	case "/watch":
		jti := i.jti("wjti")
		answer(i.app.SignWatch(appauth.WatchToken{
			Iss: e2eIss, Tenant: str("tenant"), Run: str("run"), JTI: jti, IAT: now.Unix(), EXP: now.Unix() + 60,
		}), jti)
	case "/approval":
		jti := i.jti("ajti")
		claims := map[string]any{"jti": jti, "iat": now.Unix(), "exp": now.Unix() + 300}
		for _, k := range []string{"tenant", "thread", "mjti", "run", "approval", "action_hash", "approver", "decision", "confirmation"} {
			claims[k] = str(k)
		}
		answer(i.app.SignApproval(claims), jti)
	case "/token":
		// The legacy run token a chat before the app path asked for. The
		// gateway refuses it on every call the chat makes with it.
		answer("legacy-run-token", "")
	default:
		http.NotFound(w, r)
	}
}

// TestChatAppPathEndToEnd drives artctl chat's REPL (internal/cli/chat)
// against the real gateway and the real runtime on Restate and NATS: /models
// lists the catalog through threads.v1 ListModels, a message starts a run
// whose events arrive through WatchRun with an app watch token, the run asks
// for approval of a write tool, the person's "y" reaches Approve as an
// app-signed approval command, and the tool runs before the final answer.
func TestChatAppPathEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("the chat end-to-end test needs Docker for Restate")
	}
	w := startR3World(t)

	cfg := w.cfg
	cfg.Models = []string{e2eModel}
	cfg.DefaultModel = e2eModel
	cfg.ModelClasses = map[string]string{e2eModel: agent.ModelClassLocal}
	gw := httptest.NewServer(apigw.New(cfg, w.js, w.ing))
	t.Cleanup(gw.Close)
	issuer := &chatE2EIssuer{app: w.app, hits: map[string]int{}}
	issuerSrv := httptest.NewServer(issuer)
	t.Cleanup(issuerSrv.Close)

	args := `{"title":"from the chat"}`
	w.write.reset()
	w.llm.script(func(call int) []string {
		if call == 1 {
			return r3ToolCall("write_note", args)
		}
		return e2eText("chat done")
	})

	t.Setenv("XDG_STATE_HOME", t.TempDir())
	hc := gw.Client()
	var out strings.Builder
	ctx, cancel := context.WithTimeout(w.ctx, e2eRunDeadline)
	defer cancel()
	err := chat.Run(ctx, chat.Config{
		API:    gw.URL,
		Issuer: issuerSrv.URL,
		Tenant: "chattenant",
		User:   "chatuser",
		Space:  "chatspace",
	}, strings.NewReader("/models\nplease write a note\ny\n/quit\n"), &out, chat.Clients{
		Threads: agentruntimev1connect.NewThreadServiceClient(hc, gw.URL),
		Runs:    agentruntimev1connect.NewRunServiceClient(hc, gw.URL),
		App:     threadsv1connect.NewThreadServiceClient(hc, gw.URL),
		Control: agentruntimev1connect.NewControlServiceClient(hc, gw.URL),
	})
	if err != nil {
		t.Fatalf("chat.Run: %v\n%s", err, out.String())
	}
	text := out.String()
	t.Logf("chat transcript:\n%s", text)

	if strings.Contains(text, "✗") {
		t.Errorf("the chat reported a failure:\n%s", text)
	}
	if !strings.Contains(text, "* "+e2eModel) {
		t.Errorf("ListModels: the transcript does not list %s as current:\n%s", e2eModel, text)
	}
	if !strings.Contains(text, "? approve write_note") {
		t.Errorf("WatchRun: the approval request did not reach the chat:\n%s", text)
	}
	if !strings.Contains(text, "chat done") {
		t.Errorf("WatchRun: the final answer did not reach the chat:\n%s", text)
	}
	if got, _ := w.write.calls(); len(got) != 1 || got[0] != args {
		t.Errorf("Approve: write_note ran with %q, want once with %s", got, args)
	}
	for _, path := range []string{"/watch", "/approval"} {
		if issuer.asked(path) != 1 {
			t.Errorf("issuer %s asked %d times, want 1", path, issuer.asked(path))
		}
	}
	if n := issuer.asked("/token"); n != 0 {
		t.Errorf("the chat asked for %d legacy run tokens, want none", n)
	}
}
