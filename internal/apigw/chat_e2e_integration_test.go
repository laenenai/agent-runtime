package apigw_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/apigw"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/appfake"
	"github.com/laenenai/agent-runtime/internal/labels"
	"github.com/laenenai/agent-runtime/internal/outputgrant"
)

// buildArtctl builds cmd/artctl into a temporary directory. The chat runs as
// that binary, not in this process: artctl speaks through the Go SDK, whose
// generated code registers the same proto files as the gateway's, and one
// process cannot register them twice.
func buildArtctl(ctx context.Context, t *testing.T) string {
	t.Helper()
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("the chat end-to-end test builds artctl and needs the go command: %v", err)
	}
	bin := filepath.Join(t.TempDir(), "artctl")
	bctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(bctx, goBin, "build", "-o", bin, "github.com/laenenai/agent-runtime/cmd/artctl") // #nosec G204 -- the go command and a test temp dir.
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build ./cmd/artctl: %v\n%s", err, out)
	}
	return bin
}

// runChat runs `artctl chat` with in as its terminal input. stdout is the
// chat's transcript; a failed run reports stderr too.
func runChat(ctx context.Context, bin string, in string, args ...string) (string, error) {
	return runChatIn(ctx, "", bin, in, args...)
}

// runChatIn is runChat with dir as the working directory, where /get saves.
func runChatIn(ctx context.Context, dir, bin string, in string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, bin, append([]string{"chat"}, args...)...) // #nosec G204 -- the artctl this test built, with the test's own flags.
	cmd.Dir = dir
	cmd.Stdin = strings.NewReader(in)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Run(); err != nil {
		return stdout.String(), fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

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

// TestChatAppPathEndToEnd drives artctl chat's REPL (internal/cli/chat, run as
// the artctl binary) against the real gateway and the real runtime on Restate and NATS: /models
// lists the catalog through threads.v1 ListModels, a message starts a run
// whose events arrive through WatchRun with an app watch token, the run asks
// for approval of a write tool, the person's "y" reaches Approve as an
// app-signed approval command, and the tool runs before the final answer.
func TestChatAppPathEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("the chat end-to-end test needs Docker for Restate")
	}
	w := startR3World(t)

	storage := httptest.NewServer(&fakeOutputStorage{objects: map[string][]byte{}, fields: map[string]string{}})
	t.Cleanup(storage.Close)
	grants := outputgrant.NewUploader(outputgrant.Config{
		RequireEncryption: true,
		AllowedHosts:      []string{strings.TrimPrefix(storage.URL, "http://")},
		AllowPrivate:      true,
	})
	cfg := w.cfg
	cfg.Models = []string{e2eModel}
	cfg.DefaultModel = e2eModel
	cfg.ModelClasses = map[string]string{e2eModel: agent.ModelClassLocal}
	cfg.OutputGrants = grants
	gw := httptest.NewServer(apigw.New(cfg, w.js, w.ing))
	t.Cleanup(gw.Close)
	issuer := &exportIssuer{chatE2EIssuer: &chatE2EIssuer{app: w.app, hits: map[string]int{}}, storage: storage.URL}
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
	t.Setenv("NO_COLOR", "1")
	bin := buildArtctl(w.ctx, t)
	ctx, cancel := context.WithTimeout(w.ctx, e2eRunDeadline)
	defer cancel()
	text, err := runChat(ctx, bin, "/models\nplease write a note\ny\n/quit\n",
		"--api", gw.URL,
		"--issuer", issuerSrv.URL,
		"--tenant", "chattenant",
		"--user", "chatuser",
		"--space", "chatspace",
	)
	if err != nil {
		t.Fatalf("artctl chat: %v\n%s", err, text)
	}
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
	for _, path := range []string{"/grant", "/watch", "/approval"} {
		if issuer.asked(path) != 1 {
			t.Errorf("issuer %s asked %d times, want 1", path, issuer.asked(path))
		}
	}
	if n := issuer.asked("/token"); n != 0 {
		t.Errorf("the chat asked for %d legacy run tokens, want none", n)
	}
}
