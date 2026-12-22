package apigw_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/keyring"

	threadsv1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/threads/v1"
	threadsv1connect "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/threads/v1/v1connect"
	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1/agentruntimev1connect"
	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/agex"
	"github.com/laenenai/agent-runtime/internal/apigw"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/appfake"
	"github.com/laenenai/agent-runtime/internal/approvalstate"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/authn/authtest"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/inputfetch"
	"github.com/laenenai/agent-runtime/internal/labels"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// call records the last ingress call a fakeSender received.
// For a ThreadGate call, target is the Thread object key the gate forwards to.
type call struct {
	service, key, handler string
	target                string
	in                    agent.SendInput
	err                   error
}

// fakeSender is a ThreadSender that records its last call and answers with runID.
// It is safe for concurrent use: the Connect server handles the request on its
// own goroutine.
type fakeSender struct {
	mu    sync.Mutex
	runID string
	err   error
	last  call

	// resolve records the last awakeable resolution, so a test can prove an
	// approval reached the run with the caller's answer.
	resolveID      string
	resolvePayload any
	resolveErr     error
	resolves       int
}

func (f *fakeSender) Call(_ context.Context, service, key, handler string, in, out any) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.last = call{service: service, key: key, handler: handler}
	switch gi := in.(type) {
	case agent.GateSendInput:
		f.last.target = gi.ThreadKey
		f.last.in = gi.Send
	case agent.GateEndInput:
		f.last.target = gi.ThreadKey
	}
	f.last.err = f.err
	if f.err != nil {
		return f.err
	}
	if out == nil {
		// CancelRun's handler has no response body.
		return nil
	}
	sendOut, ok := out.(*agent.SendOutput)
	if !ok {
		return errors.New("apigw_test: unexpected out type")
	}
	*sendOut = agent.SendOutput{RunID: f.runID}
	return nil
}

// ResolveAwakeable records the approval it was asked to deliver.
func (f *fakeSender) ResolveAwakeable(_ context.Context, id string, payload any) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.resolveID = id
	f.resolvePayload = payload
	f.resolves++
	return f.resolveErr
}

// resolved returns the last resolution and how many were attempted.
func (f *fakeSender) resolved() (string, any, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.resolveID, f.resolvePayload, f.resolves
}

func (f *fakeSender) snapshot() call {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.last
}

type clients struct {
	// fake signs the app objects the test's calls carry.
	fake *appfake.App
	app  threadsv1connect.ThreadServiceClient
	runs agentruntimev1connect.RunServiceClient
	keys keyring.KeyManager
	// watchSeq keeps every minted watch token's jti unique: the gateway
	// records each jti it accepts.
	watchSeq int
}

// newClients mounts apigw.New behind an httptest server and returns Connect
// clients for its services. The gateway trusts one development app issuer
// (authtest.DefaultIssuer), so a test mints the app objects its calls carry —
// watch tokens for WatchRun and GetArtifact, message tokens for the app
// SendMessage — through clients.app.
func newClients(t *testing.T, cfg apigw.Config, js jetstream.JetStream, s apigw.ThreadSender) clients {
	t.Helper()
	app := appfake.Start(t, appfake.Options{
		Iss:          authtest.DefaultIssuer,
		DeploymentID: "agent-runtime:test",
	})
	if cfg.App == nil {
		cfg.App = appTestRegistry(t, app)
	}
	if cfg.Replay == nil {
		cfg.Replay = authn.NewMemoryReplayCache()
	}
	if cfg.Keys == nil {
		cfg.Keys = testenv.Keys(t)
	}
	srv := httptest.NewServer(apigw.New(cfg, js, s))
	t.Cleanup(srv.Close)
	hc := srv.Client()
	return clients{
		fake: app,
		app:  threadsv1connect.NewThreadServiceClient(hc, srv.URL),
		runs: agentruntimev1connect.NewRunServiceClient(hc, srv.URL),
		keys: cfg.Keys,
	}
}

// appTestRegistry is the development registry that trusts the shared test
// issuer, with no client-certificate pin: a loopback caller may identify
// itself by its signed objects alone, which is what these tests do.
func appTestRegistry(t *testing.T, app *appfake.App) *appauth.Registry {
	t.Helper()
	path := filepath.Join(t.TempDir(), "issuers.yaml")
	doc := fmt.Sprintf("deployment_id: %s\nissuers:\n  - iss: %s\n    name: app\n    jwks_url: %s\n    dev: true\n",
		"agent-runtime:test", authtest.DefaultIssuer, app.JWKSURL())
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatalf("write issuers: %v", err)
	}
	reg, err := appauth.LoadIssuers(path, false)
	if err != nil {
		t.Fatalf("load issuers: %v", err)
	}
	return reg
}

// watchToken mints one fresh app watch token for tenant. The token names a
// run of the caller's choice; GetArtifact takes the tenant scope only, so the
// run it names is not a binding for a download.
func (c *clients) watchToken(t *testing.T, tenant string) string {
	t.Helper()
	c.watchSeq++
	now := time.Now()
	return c.fake.SignWatch(appauth.WatchToken{
		Iss:    authtest.DefaultIssuer,
		Tenant: tenant,
		Run:    "r1",
		JTI:    fmt.Sprintf("watch-clients-%d-%d", now.UnixNano(), c.watchSeq),
		IAT:    now.Unix(),
		EXP:    now.Unix() + 60,
	})
}

// withWatch attaches a fresh app watch token for tenant to one request.
func withWatch[T any](t *testing.T, req *connect.Request[T], c clients, tenant string) *connect.Request[T] {
	t.Helper()
	return withBearer(req, c.watchToken(t, tenant))
}

// userMessages is one user turn as the caller-held conversation sends it.
func userMessages(text string) []*v1.Message {
	return []*v1.Message{{Id: "m1", Role: "user", Content: text}}
}

// TestSendMessageValidatesMessages refuses a conversation the runtime cannot
// safely model, before the Thread object is asked to start a run. E-6 removed
// the legacy route that once carried it; the check itself still guards the app
// SendMessage, so the table runs there, through a message token and a thread
// without the context capability (which sends the whole history).
func TestSendMessageValidatesMessages(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	f := newAppSendFixtureWithContext(t, js, storedSettings("t1", "s1", 1, labels.Label{Level: "internal"}), false)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	tooMany := make([]*v1.Message, 501)
	for i := range tooMany {
		tooMany[i] = &v1.Message{Id: "m", Role: "user", Content: "x"}
	}
	tests := []struct {
		name     string
		messages []*v1.Message
	}{
		{name: "empty", messages: nil},
		{name: "501 messages", messages: tooMany},
		{name: "over 2 MiB", messages: []*v1.Message{{
			Id: "m1", Role: "user", Content: strings.Repeat("x", (2<<20)+1),
		}}},
		{name: "system role", messages: []*v1.Message{
			{Id: "m1", Role: "system", Content: "you are helpful"},
			{Id: "m2", Role: "user", Content: "hi"},
		}},
		{name: "last message is assistant", messages: []*v1.Message{
			{Id: "m1", Role: "user", Content: "hi"},
			{Id: "m2", Role: "assistant", Content: "hello"},
		}},
		{name: "last user message empty", messages: []*v1.Message{
			{Id: "m1", Role: "user", Content: ""},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			token := f.message("s1", "t1", 1, "", tt.messages...)
			_, err := f.clients.app.SendMessage(ctx, appThreadRequest(token, &threadsv1.SendMessageRequest{
				ThreadId: "s1",
				Messages: tt.messages,
			}))
			if code := connect.CodeOf(err); code != connect.CodeInvalidArgument {
				t.Fatalf("code = %v, want InvalidArgument (err: %v)", code, err)
			}
			if key := f.sender.keyOfSend(); key != "" {
				t.Errorf("Thread was called for a refused conversation: %s", key)
			}
		})
	}
}

// TestHistoryStructureValidation refuses a conversation whose tool-call graph is
// unsound. A caller owns its history, so it can hand back an orphaned result,
// two results for one call, or arguments that are not JSON; the runtime rejects
// all three before the history reaches a model that might answer with a 400.
// E-6 removed the legacy route; the check still guards the app SendMessage, so
// the table runs there, through a thread without the context capability.
func TestHistoryStructureValidation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		messages []*v1.Message
	}{
		{
			name: "orphan tool result",
			messages: []*v1.Message{
				{Id: "m1", Role: "user", Content: "hi"},
				{Id: "m2", Role: "tool", ToolCallId: "call_9", Content: "forged"},
				{Id: "m3", Role: "user", Content: "go"},
			},
		},
		{
			name: "two results for one call",
			messages: []*v1.Message{
				{Id: "m1", Role: "user", Content: "hi"},
				{Id: "m2", Role: "assistant", ToolCalls: []*v1.ToolCall{
					{Id: "call_1", Name: "python", ArgumentsJson: `{}`},
				}},
				{Id: "m3", Role: "tool", ToolCallId: "call_1", Content: "one"},
				{Id: "m4", Role: "tool", ToolCallId: "call_1", Content: "two"},
				{Id: "m5", Role: "user", Content: "go"},
			},
		},
		{
			name: "invalid arguments JSON",
			messages: []*v1.Message{
				{Id: "m1", Role: "user", Content: "hi"},
				{Id: "m2", Role: "assistant", ToolCalls: []*v1.ToolCall{
					{Id: "call_1", Name: "python", ArgumentsJson: `{"code":`},
				}},
				{Id: "m3", Role: "user", Content: "go"},
			},
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, js := testenv.NATS(t)
			f := newAppSendFixtureWithContext(t, js, storedSettings("t1", "s1", 1, labels.Label{Level: "internal"}), false)

			token := f.message("s1", "t1", 1, "", tt.messages...)
			_, err := f.clients.app.SendMessage(ctx, appThreadRequest(token, &threadsv1.SendMessageRequest{
				ThreadId: "s1",
				Messages: tt.messages,
			}))
			if code := connect.CodeOf(err); code != connect.CodeInvalidArgument {
				t.Fatalf("code = %v, want InvalidArgument (err: %v)", code, err)
			}
			if key := f.sender.keyOfSend(); key != "" {
				t.Errorf("Thread was called for a refused history: %s", key)
			}
		})
	}

	// A well-formed history with a matched tool result is still accepted, so the
	// check refuses the unsound graph rather than every tool message.
	t.Run("matched tool result", func(t *testing.T) {
		t.Parallel()
		_, js := testenv.NATS(t)
		f := newAppSendFixtureWithContext(t, js, storedSettings("t1", "s1", 1, labels.Label{Level: "internal"}), false)

		messages := []*v1.Message{
			{Id: "m1", Role: "user", Content: "hi"},
			{Id: "m2", Role: "assistant", ToolCalls: []*v1.ToolCall{
				{Id: "call_1", Name: "python", ArgumentsJson: `{"code":"print(1)"}`},
			}},
			{Id: "m3", Role: "tool", ToolCallId: "call_1", Content: "1"},
			{Id: "m4", Role: "user", Content: "thanks"},
		}
		token := f.message("s1", "t1", 1, "", messages...)
		if _, err := f.clients.app.SendMessage(ctx, appThreadRequest(token, &threadsv1.SendMessageRequest{
			ThreadId: "s1",
			Messages: messages,
		})); err != nil {
			t.Fatalf("SendMessage: %v", err)
		}
		if key := f.sender.keyOfSend(); key == "" {
			t.Error("ThreadGate was not called for a valid history")
		}
	})
}

// TestApproveOtherTenantNotFound proves a signed command naming another
// tenant for the run learns nothing: the answer is the same NotFound as an
// absent run and the decision is never recorded or delivered.
func TestApproveOtherTenantNotFound(t *testing.T) {
	f := newApproveFixture(t, approveFixtureOpts{})
	ctx := approveCtx(t)
	raw := f.commandWith(map[string]any{"tenant": "t2"})
	_, err := f.runs.Approve(ctx, approveRequest(approvalRun, approvalID, raw, true))
	if code := connect.CodeOf(err); code != connect.CodeNotFound {
		t.Fatalf("code = %v, want NotFound (err: %v)", code, err)
	}
	if f.sender.transitionHits != 0 || f.sender.deliverHits != 0 {
		t.Errorf("transition=%d deliver=%d, want 0", f.sender.transitionHits, f.sender.deliverHits)
	}
}

// TestApproveStaleApprovalFailedPrecondition proves an approval that was
// already answered differently is refused as no longer pending, not as a
// transport failure the caller should retry.
func TestApproveStaleApprovalFailedPrecondition(t *testing.T) {
	f := newApproveFixture(t, approveFixtureOpts{})
	ctx := approveCtx(t)

	won, _, err := f.approvals.Transition(ctx, f.approvalKey,
		approvalstate.Record{State: approvalstate.StatePending},
		approvalstate.Record{
			State:    approvalstate.StateDecided,
			Decision: "reject",
			Approver: "idn_other_approver",
			Author:   "approve:earlier",
		})
	if err != nil || !won {
		t.Fatalf("seed earlier decision: won=%v err=%v", won, err)
	}

	raw := f.command()
	_, err = f.runs.Approve(ctx, approveRequest(approvalRun, approvalID, raw, true))
	if code := connect.CodeOf(err); code != connect.CodeFailedPrecondition {
		t.Fatalf("code = %v, want FailedPrecondition (err: %v)", code, err)
	}
	if !strings.Contains(err.Error(), "approval is no longer pending") {
		t.Errorf("error %q does not say the approval is no longer pending", err)
	}
	if f.sender.transitionHits != 1 || f.sender.deliverHits != 0 {
		t.Errorf("transition=%d deliver=%d, want 1 transition and 0 deliveries", f.sender.transitionHits, f.sender.deliverHits)
	}
}

// TestApproveRejectsInvalidApprovalID proves the request's approval ID must
// match the signed command and is refused as invalid_argument, never reaching
// the CAS or delivery.
func TestApproveRejectsInvalidApprovalID(t *testing.T) {
	f := newApproveFixture(t, approveFixtureOpts{})
	ctx := approveCtx(t)

	for _, id := range []string{"", "a b", "a\nb", strings.Repeat("a", 513)} {
		raw := f.command()
		_, err := f.runs.Approve(ctx, approveRequest(approvalRun, id, raw, true))
		if code := connect.CodeOf(err); code != connect.CodeInvalidArgument {
			t.Errorf("Approve(%q) code = %v, want InvalidArgument (err: %v)", id, code, err)
		}
	}
	if f.sender.transitionHits != 0 || f.sender.deliverHits != 0 {
		t.Errorf("transition=%d deliver=%d, want 0", f.sender.transitionHits, f.sender.deliverHits)
	}
}

// TestGetArtifactStreams streams one exported file, with the first chunk
// carrying the total size and the base name.
func TestGetArtifactStreams(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	c := newClients(t, apigw.Config{}, js, &fakeSender{})
	publishAll(t, events.NewPublisher(js), "t1", "r1", events.RunStarted)
	putArtifact(t, js, c.keys, testTenantKey("t1"), "artifacts/th1/r1/out/a.txt", "hello")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stream, err := c.runs.GetArtifact(ctx, withWatch(t, connect.NewRequest(&v1.GetArtifactRequest{
		ThreadId: "th1",
		RunId:    "r1",
		Path:     "out/a.txt",
	}), c, "t1"))
	got, err := drainArtifact(stream, err)
	if err != nil {
		t.Fatalf("GetArtifact: %v", err)
	}
	if got.data != "hello" {
		t.Errorf("artifact = %q, want %q", got.data, "hello")
	}
	if got.total != 5 {
		t.Errorf("total size = %d, want 5", got.total)
	}
	if got.name != "a.txt" {
		t.Errorf("name = %q, want %q", got.name, "a.txt")
	}
}

// TestGetArtifactLatestRunByPath chooses the newest run that exported a path
// when the request names none.
func TestGetArtifactLatestRunByPath(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	c := newClients(t, apigw.Config{}, js, &fakeSender{})
	putArtifact(t, js, c.keys, testTenantKey("t1"), "artifacts/th1/r1/out/a.txt", "first")
	time.Sleep(10 * time.Millisecond)
	putArtifact(t, js, c.keys, testTenantKey("t1"), "artifacts/th1/r2/out/a.txt", "second")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stream, err := c.runs.GetArtifact(ctx, withWatch(t, connect.NewRequest(&v1.GetArtifactRequest{
		ThreadId: "th1",
		Path:     "out/a.txt",
	}), c, "t1"))
	got, err := drainArtifact(stream, err)
	if err != nil {
		t.Fatalf("GetArtifact: %v", err)
	}
	if got.data != "second" {
		t.Errorf("artifact = %q, want the newest run's %q", got.data, "second")
	}
}

// TestGetArtifactByBaseName proves /get finds a run's one export by its bare
// file name, with and without a run ID, when no export has that exact path.
func TestGetArtifactByBaseName(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	c := newClients(t, apigw.Config{}, js, &fakeSender{})
	publishAll(t, events.NewPublisher(js), "t1", "r1", events.RunStarted)
	putArtifact(t, js, c.keys, testTenantKey("t1"), "artifacts/th1/r1/out/deck.pdf", "pdf")
	putArtifact(t, js, c.keys, testTenantKey("t1"), "artifacts/th1/r1/out/notes.txt", "notes")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	for _, runID := range []string{"", "r1"} {
		stream, err := c.runs.GetArtifact(ctx, withWatch(t, connect.NewRequest(&v1.GetArtifactRequest{
			ThreadId: "th1",
			RunId:    runID,
			Path:     "deck.pdf",
		}), c, "t1"))
		got, err := drainArtifact(stream, err)
		if err != nil {
			t.Fatalf("GetArtifact(run %q): %v", runID, err)
		}
		if got.data != "pdf" {
			t.Errorf("GetArtifact(run %q) = %q, want the deck", runID, got.data)
		}
		if got.name != "deck.pdf" {
			t.Errorf("GetArtifact(run %q) name = %q, want deck.pdf", runID, got.name)
		}
	}
}

// TestGetArtifactAmbiguousBaseName proves that when a run exported two files
// with the same base name, /get names both instead of choosing one.
func TestGetArtifactAmbiguousBaseName(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	c := newClients(t, apigw.Config{}, js, &fakeSender{})
	putArtifact(t, js, c.keys, testTenantKey("t1"), "artifacts/th1/r1/out/deck.pdf", "first")
	time.Sleep(10 * time.Millisecond)
	putArtifact(t, js, c.keys, testTenantKey("t1"), "artifacts/th1/r1/final/deck.pdf", "second")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	stream, err := c.runs.GetArtifact(ctx, withWatch(t, connect.NewRequest(&v1.GetArtifactRequest{
		ThreadId: "th1",
		Path:     "deck.pdf",
	}), c, "t1"))
	if err == nil {
		for stream.Receive() {
		}
		err = stream.Err()
	}
	if code := connect.CodeOf(err); code != connect.CodeFailedPrecondition {
		t.Fatalf("code = %v, want FailedPrecondition (err: %v)", code, err)
	}
	const want = `several exports are named "deck.pdf": out/deck.pdf, final/deck.pdf — ask for one of them`
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("error = %v, want %q", err, want)
	}
}

// TestGetArtifactBaseNameStaysInThread proves a bare-name lookup never leaves
// the caller's thread, even when another thread of the tenant has that name.
func TestGetArtifactBaseNameStaysInThread(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	c := newClients(t, apigw.Config{}, js, &fakeSender{})
	putArtifact(t, js, c.keys, testTenantKey("t1"), "artifacts/th1/r1/out/a.txt", "mine")
	putArtifact(t, js, c.keys, testTenantKey("t1"), "artifacts/th2/r1/out/deck.pdf", "secret")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	stream, err := c.runs.GetArtifact(ctx, withWatch(t, connect.NewRequest(&v1.GetArtifactRequest{
		ThreadId: "th1",
		Path:     "deck.pdf",
	}), c, "t1"))
	if err == nil {
		for stream.Receive() {
		}
		err = stream.Err()
	}
	if code := connect.CodeOf(err); code != connect.CodeNotFound {
		t.Fatalf("code = %v, want NotFound (err: %v)", code, err)
	}
}

// TestGetArtifactRejectsTraversal proves /get never builds a key from a path
// that could climb out of the thread's artifacts.
func TestGetArtifactRejectsTraversal(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	c := newClients(t, apigw.Config{}, js, &fakeSender{})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, p := range []string{"../x", "/etc/passwd", "a/../../x", "", "a//b"} {
		stream, err := c.runs.GetArtifact(ctx, withWatch(t, connect.NewRequest(&v1.GetArtifactRequest{
			ThreadId: "th1",
			Path:     p,
		}), c, "t1"))
		if err == nil {
			for stream.Receive() {
			}
			err = stream.Err()
		}
		if code := connect.CodeOf(err); code != connect.CodeInvalidArgument {
			t.Errorf("GetArtifact(%q) code = %v, want InvalidArgument (err: %v)", p, code, err)
		}
	}
}

// TestGetArtifactOtherThreadNotFound proves another thread's artifact is
// indistinguishable from a missing one.
func TestGetArtifactOtherThreadNotFound(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	c := newClients(t, apigw.Config{}, js, &fakeSender{})
	publishAll(t, events.NewPublisher(js), "t1", "r1", events.RunStarted)
	putArtifact(t, js, c.keys, testTenantKey("t1"), "artifacts/other/r1/out/a.txt", "secret")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stream, err := c.runs.GetArtifact(ctx, withWatch(t, connect.NewRequest(&v1.GetArtifactRequest{
		ThreadId: "th1",
		RunId:    "r1",
		Path:     "out/a.txt",
	}), c, "t1"))
	if err == nil {
		for stream.Receive() {
		}
		err = stream.Err()
	}
	if code := connect.CodeOf(err); code != connect.CodeNotFound {
		t.Fatalf("code = %v, want NotFound (err: %v)", code, err)
	}
}

// TestGetArtifactOtherTenantNotFound proves a run belonging to another tenant
// never yields an artifact, and the tenant bucket is the caller's own.
func TestGetArtifactOtherTenantNotFound(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	c := newClients(t, apigw.Config{}, js, &fakeSender{})
	publishAll(t, events.NewPublisher(js), "t1", "r1", events.RunStarted)
	putArtifact(t, js, c.keys, testTenantKey("t1"), "artifacts/th1/r1/out/a.txt", "secret")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stream, err := c.runs.GetArtifact(ctx, withWatch(t, connect.NewRequest(&v1.GetArtifactRequest{
		ThreadId: "th1",
		RunId:    "r1",
		Path:     "out/a.txt",
	}), c, "t2"))
	if err == nil {
		for stream.Receive() {
		}
		err = stream.Err()
	}
	if code := connect.CodeOf(err); code != connect.CodeNotFound {
		t.Fatalf("code = %v, want NotFound (err: %v)", code, err)
	}
}

// testTenantKey derives the tenant key the dev-auth test client addresses:
// its verified issuer is authtest.DefaultIssuer.
func testTenantKey(tenant string) tenancy.Key {
	return tenancy.KeyFor(authtest.DefaultIssuer, tenant)
}

// putArtifact stores one sealed object in a tenant's workspace bucket. The
// thread is the key's second segment: artifacts/<thread>/... and
// uploads/<thread>/...
func putArtifact(t *testing.T, js jetstream.JetStream, keys keyring.KeyManager, tenantKey tenancy.Key, key, content string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	thread := keyThread(key)
	if !natsx.ValidID(thread) {
		t.Fatalf("artifact key %q names no thread", key)
	}
	store, err := natsx.WorkspaceBucket(ctx, js, tenantKey, keys)
	if err != nil {
		t.Fatalf("workspace bucket: %v", err)
	}
	if _, err := store.Put(ctx, tenantKey, thread, key, strings.NewReader(content)); err != nil {
		t.Fatalf("put %s: %v", key, err)
	}
}

// keyThread is the thread segment of a workspace object key.
func keyThread(key string) string {
	parts := strings.Split(key, "/")
	if len(parts) < 2 {
		return ""
	}
	return parts[1]
}

// readWorkspaceObject reads one sealed object back as a string.
func readWorkspaceObject(ctx context.Context, store *natsx.SealedStore, tenantKey tenancy.Key, thread, key string) (string, error) {
	rc, err := store.Get(ctx, tenantKey, thread, key)
	if err != nil {
		return "", err
	}
	defer func() { _ = rc.Close() }()
	data, err := io.ReadAll(rc)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// artifact is what drainArtifact collected.
type artifact struct {
	data  string
	total int64
	name  string
}

// drainArtifact reads an artifact stream to its end.
func drainArtifact(stream *connect.ServerStreamForClient[v1.ArtifactChunk], err error) (artifact, error) {
	var got artifact
	if err != nil {
		return got, err
	}
	var data []byte
	for stream.Receive() {
		chunk := stream.Msg()
		if chunk.GetTotalSize() != 0 && got.total == 0 {
			got.total = chunk.GetTotalSize()
		}
		if chunk.GetName() != "" && got.name == "" {
			got.name = chunk.GetName()
		}
		data = append(data, chunk.GetData()...)
	}
	if err := stream.Err(); err != nil {
		return got, err
	}
	got.data = string(data)
	return got, nil
}

// TestWatchRunReplayAndResume replays a run's events and resumes after a
// sequence the client already has.
func TestWatchRunReplayAndResume(t *testing.T) {
	t.Parallel()
	f := newWatchFixture(t, watchFixtureOpts{})
	f.seedRun(watchIssuer, watchTenantID, "r1",
		events.RunStarted, events.TextMessageContent, events.RunFinished)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	got, err := watchEvents(ctx, f.runs, "r1",
		f.token(f.app, watchIssuer, watchTenantID, "r1"))
	if err != nil {
		t.Fatalf("WatchRun: %v", err)
	}
	var seqs []uint64
	var types []string
	for _, e := range got {
		seqs = append(seqs, e.Seq)
		types = append(types, e.Type)
	}
	if len(seqs) != 3 || seqs[0] != 1 || seqs[1] != 2 || seqs[2] != 3 {
		t.Fatalf("seqs = %v, want [1 2 3]", seqs)
	}
	want := []string{"RUN_STARTED", "TEXT_MESSAGE_CONTENT", "RUN_FINISHED"}
	for i := range want {
		if types[i] != want[i] {
			t.Fatalf("types = %v, want %v", types, want)
		}
	}

	req := watchReq("r1", f.token(f.app, watchIssuer, watchTenantID, "r1"))
	req.Msg.AfterSeq = 2
	got, err = drainStream(f.runs.WatchRun(ctx, req))
	if err != nil {
		t.Fatalf("WatchRun after seq 2: %v", err)
	}
	if len(got) != 1 || got[0].Seq != 3 {
		t.Fatalf("resumed seqs = %v, want [3]", seqsOf(got))
	}
}

func TestWatchRunOtherTenantRejected(t *testing.T) {
	t.Parallel()
	f := newWatchFixture(t, watchFixtureOpts{})
	f.seedRun(watchIssuer, watchTenantID, "r1",
		events.RunStarted, events.TextMessageContent, events.RunFinished)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	got, err := watchEvents(ctx, f.runs, "r1",
		f.token(f.app, watchIssuer, "t2", "r1"))
	if len(got) != 0 {
		t.Fatalf("received %d events for another tenant, want none", len(got))
	}
	if code := connect.CodeOf(err); code != connect.CodeNotFound {
		t.Fatalf("code = %v, want NotFound (err: %v)", code, err)
	}
}

// drainStream reads a stream to its end, returning the events and the stream's
// error.
func drainStream(stream *connect.ServerStreamForClient[v1.RunEvent], err error) ([]*v1.RunEvent, error) {
	if err != nil {
		return nil, err
	}
	var out []*v1.RunEvent
	for stream.Receive() {
		out = append(out, stream.Msg())
	}
	return out, stream.Err()
}

func publishAll(t *testing.T, pub events.Publisher, tenant, runID string, types ...events.Type) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, typ := range types {
		e := events.Event{TenantKey: tenancy.KeyFor(authtest.DefaultIssuer, tenant), RunID: runID, Type: typ, TS: time.Now().UTC()}
		if err := pub.Publish(ctx, e); err != nil {
			t.Fatalf("publish %s: %v", typ, err)
		}
	}
}

func seqsOf(events []*v1.RunEvent) []uint64 {
	seqs := make([]uint64, 0, len(events))
	for _, e := range events {
		seqs = append(seqs, e.Seq)
	}
	return seqs
}

// sendAppInputs sends one app message for thread s1 of tenant t1 carrying
// input files, through a fixture whose gateway fetches with inputs. The
// message token commits to the manifest the request's files recompute.
func sendAppInputs(ctx context.Context, t *testing.T, f *appSendFixture, files []*v1.InputFile, msgs ...*v1.Message) error {
	t.Helper()
	entries := make([]appauth.InputEntry, 0, len(files))
	for _, file := range files {
		label, err := labels.Parse(file.GetLevel(), file.GetCompartments())
		if err != nil {
			t.Fatalf("test label: %v", err)
		}
		entries = append(entries, appauth.InputEntry{
			Set: "input", Name: file.GetName(), SHA256: file.GetSha256(), Label: label,
		})
	}
	digest := ""
	if len(entries) > 0 {
		digest = inputsDigest(t, entries...)
	}
	token := f.message("s1", "t1", 1, digest, msgs...)
	_, err := f.clients.app.SendMessage(ctx, appThreadRequest(token, &threadsv1.SendMessageRequest{
		ThreadId:   "s1",
		Messages:   msgs,
		InputFiles: files,
	}))
	return err
}

// appSendInputsFixture is the app-send fixture whose gateway fetches inputs
// with the given fetcher and stages into its own keys.
func appSendInputsFixture(t *testing.T, js jetstream.JetStream, inputs *inputfetch.Fetcher) *appSendFixture {
	t.Helper()
	return newAppSendFixtureWithCapabilities(t, js, storedSettings("t1", "s1", 1, labels.Label{Level: "internal"}), false, false,
		func(cfg *apigw.Config) {
			cfg.Inputs = inputs
			cfg.Keys = testenv.Keys(t)
		})
}

// zeroSHA is a well-formed sha-256 claim for rows whose hash is never
// compared: the intake refuses them before it, but the manifest the message
// token commits to still requires the shape.
const zeroSHA = "0000000000000000000000000000000000000000000000000000000000000000"

// TestSendMessageInputErrorCodes pins the mapping from each inputfetch Kind to
// the Connect code a caller sees, and that the message is exactly the typed
// error's text: the file's name, never the URL. E-6 removed the legacy route;
// the mapping still guards the app SendMessage, so the table runs there.
func TestSendMessageInputErrorCodes(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)

	ciphertext := func() []byte {
		other, err := agex.Generate()
		if err != nil {
			t.Fatalf("generate age identity: %v", err)
		}
		return encryptTo(t, agex.Recipient(other), []byte("input encrypted to another runtime"))
	}()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/refused":
			http.Error(w, "denied", http.StatusForbidden)
		case "/unavailable":
			http.Error(w, "broken", http.StatusInternalServerError)
		case "/large":
			w.Header().Set("Content-Length", "4096")
			_, _ = w.Write(make([]byte, 4096))
		case "/hash":
			_, _ = w.Write([]byte("the wrong bytes"))
		case "/encrypted":
			_, _ = w.Write(ciphertext)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse input server URL: %v", err)
	}
	inputs := inputfetch.New(inputfetch.Config{
		AllowedHosts: []string{u.Hostname()},
		AllowPrivate: true,
		MaxBytes:     1 << 10,
	})

	tests := []struct {
		name string
		file *v1.InputFile
		want connect.Code
		msg  string
	}{
		{
			name: "invalid name",
			file: &v1.InputFile{Name: "../x", Url: srv.URL + "/hash", Sha256: zeroSHA},
			want: connect.CodeInvalidArgument,
			msg:  `input "../x": invalid file name`,
		},
		{
			name: "host not allowed",
			file: &v1.InputFile{Name: "a.txt", Url: "https://evil.example/x", Sha256: zeroSHA},
			want: connect.CodeInvalidArgument,
			msg:  `input "a.txt": host not allowed`,
		},
		{
			name: "refused",
			file: &v1.InputFile{Name: "a.txt", Url: srv.URL + "/refused", Sha256: zeroSHA},
			want: connect.CodeFailedPrecondition,
			msg:  `input "a.txt": the link was refused or has expired`,
		},
		{
			name: "too large",
			file: &v1.InputFile{Name: "a.txt", Url: srv.URL + "/large", Sha256: zeroSHA},
			want: connect.CodeResourceExhausted,
			msg:  `input "a.txt": larger than 1 KiB`,
		},
		{
			name: "hash mismatch",
			file: &v1.InputFile{Name: "a.txt", Url: srv.URL + "/hash", Sha256: strings.Repeat("0", 64)},
			want: connect.CodeInvalidArgument,
			msg:  `input "a.txt": content does not match sha256`,
		},
		{
			name: "unavailable",
			file: &v1.InputFile{Name: "a.txt", Url: srv.URL + "/unavailable", Sha256: zeroSHA},
			want: connect.CodeUnavailable,
			msg:  `input "a.txt": could not be downloaded`,
		},
		{
			name: "undecryptable",
			file: &v1.InputFile{Name: "a.txt", Url: srv.URL + "/encrypted", Sha256: zeroSHA},
			want: connect.CodeInvalidArgument,
			msg:  `input "a.txt": cannot be decrypted`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := appSendInputsFixture(t, js, inputs)

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			err := sendAppInputs(ctx, t, f, []*v1.InputFile{tt.file}, userMessages("read it")...)
			if got := connect.CodeOf(err); got != tt.want {
				t.Fatalf("code = %v, want %v (err: %v)", got, tt.want, err)
			}
			var connectErr *connect.Error
			if !errors.As(err, &connectErr) {
				t.Fatalf("error = %T, want a Connect error", err)
			}
			if got := connectErr.Message(); got != tt.msg {
				t.Errorf("message = %q, want %q", got, tt.msg)
			}
			if key := f.sender.keyOfSend(); key != "" {
				t.Errorf("Thread was called for a refused input: %s", key)
			}
		})
	}
}

// TestSendMessageInputFailureStartsNoRun proves a failed intake is atomic
// across the request: the first file's object is deleted, no run is started and
// nothing remains under the thread's upload prefix. E-6 removed the legacy
// route; the guarantee still guards the app SendMessage.
func TestSendMessageInputFailureStartsNoRun(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/boom" {
			http.Error(w, "broken", http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte("first file"))
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse input server URL: %v", err)
	}
	inputs := inputfetch.New(inputfetch.Config{
		AllowedHosts: []string{u.Hostname()},
		AllowPrivate: true,
	})

	f := appSendInputsFixture(t, js, inputs)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	firstSum := sha256.Sum256([]byte("first file"))
	err = sendAppInputs(ctx, t, f, []*v1.InputFile{
		{Name: "first.txt", Url: srv.URL + "/first", Sha256: hex.EncodeToString(firstSum[:])},
		{Name: "second.txt", Url: srv.URL + "/boom", Sha256: zeroSHA},
	}, userMessages("read both")...)
	if got := connect.CodeOf(err); got != connect.CodeUnavailable {
		t.Fatalf("code = %v, want Unavailable (err: %v)", got, err)
	}
	if key := f.sender.keyOfSend(); key != "" {
		t.Errorf("Thread was called despite a failed input: %s", key)
	}

	store, err := natsx.WorkspaceBucket(ctx, js, testTenantKey("t1"), f.clients.keys)
	if err != nil {
		t.Fatalf("workspace bucket: %v", err)
	}
	infos, err := store.List(ctx, testTenantKey("t1"))
	if err != nil {
		t.Fatalf("list the workspace: %v", err)
	}
	for _, info := range infos {
		if strings.HasPrefix(info.Name, "uploads/") {
			t.Errorf("refused intake left object %q staged", info.Name)
		}
	}
}

// TestSendMessageDuplicateInputNames proves the request's file list is one
// namespace: a duplicate is refused before the object store or the network is
// touched. E-6 removed the dev-file list that shared it; the rule stands for
// the input files an app sends.
func TestSendMessageDuplicateInputNames(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)

	var fetches atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fetches.Add(1)
		_, _ = w.Write([]byte("from the link"))
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse input server URL: %v", err)
	}
	inputs := inputfetch.New(inputfetch.Config{
		AllowedHosts: []string{u.Hostname()},
		AllowPrivate: true,
	})

	f := appSendInputsFixture(t, js, inputs)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dataSum := sha256.Sum256([]byte("from the link"))
	err = sendAppInputs(ctx, t, f, []*v1.InputFile{
		{Name: "data.csv", Url: srv.URL + "/data.csv", Sha256: hex.EncodeToString(dataSum[:])},
		{Name: "data.csv", Url: srv.URL + "/data.csv", Sha256: hex.EncodeToString(dataSum[:])},
	}, userMessages("read it")...)
	if got := connect.CodeOf(err); got != connect.CodeInvalidArgument {
		t.Fatalf("code = %v, want InvalidArgument (err: %v)", got, err)
	}
	if got := fetches.Load(); got != 0 {
		t.Errorf("the duplicate was fetched %d times, want none", got)
	}
	if key := f.sender.keyOfSend(); key != "" {
		t.Errorf("Thread was called for a duplicate name: %s", key)
	}
}

