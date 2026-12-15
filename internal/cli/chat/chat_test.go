package chat_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	v1connect "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1/agentruntimev1connect"
	"github.com/laenenai/agent-runtime/internal/cli/chat"
	"github.com/laenenai/agent-runtime/internal/natsx"
)

// fakeSessions records the last SendMessage request.
type fakeSessions struct {
	mu           sync.Mutex
	got          *v1.SendMessageRequest
	tenant, user string
	runID        string
	err          error
	models       []string
	defaultModel string
	listErr      error
}

func (f *fakeSessions) SendMessage(
	_ context.Context,
	req *connect.Request[v1.SendMessageRequest],
) (*connect.Response[v1.SendMessageResponse], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.got = req.Msg
	f.tenant = req.Header().Get("X-Tenant")
	f.user = req.Header().Get("X-User")
	if f.err != nil {
		return nil, f.err
	}
	runID := f.runID
	if runID == "" {
		runID = "r1"
	}
	return connect.NewResponse(&v1.SendMessageResponse{RunId: runID}), nil
}

func (f *fakeSessions) ListModels(
	_ context.Context,
	_ *connect.Request[v1.ListModelsRequest],
) (*connect.Response[v1.ListModelsResponse], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.listErr != nil {
		return nil, f.listErr
	}
	return connect.NewResponse(&v1.ListModelsResponse{
		Models:       f.models,
		DefaultModel: f.defaultModel,
	}), nil
}

func (f *fakeSessions) snapshot() (*v1.SendMessageRequest, string, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.got, f.tenant, f.user
}

// fakeRuns streams a fixed event list. When cancel is set it cancels the
// caller's context after the events, to behave like a viewer pressing Ctrl+C.
// It records every CancelRun request.
type fakeRuns struct {
	mu       sync.Mutex
	events   []*v1.RunEvent
	cancel   context.CancelFunc
	canceled []string
}

func (f *fakeRuns) WatchRun(
	ctx context.Context,
	_ *connect.Request[v1.WatchRunRequest],
	stream *connect.ServerStream[v1.RunEvent],
) error {
	for _, e := range f.events {
		if err := stream.Send(e); err != nil {
			return err
		}
	}
	if f.cancel != nil {
		f.cancel()
		// The bound keeps a regression from hanging the test's server cleanup:
		// a handler that never returns would block httptest's Close.
		select {
		case <-ctx.Done():
		case <-time.After(5 * time.Second):
		}
		return ctx.Err()
	}
	return nil
}

func (f *fakeRuns) CancelRun(
	_ context.Context,
	req *connect.Request[v1.CancelRunRequest],
) (*connect.Response[v1.CancelRunResponse], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.canceled = append(f.canceled, req.Msg.GetRunId())
	return connect.NewResponse(&v1.CancelRunResponse{}), nil
}

func (f *fakeRuns) cancelledRuns() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.canceled...)
}

// newClients mounts both fake services behind one httptest server.
func newClients(
	t *testing.T,
	sessions *fakeSessions,
	runs *fakeRuns,
) (v1connect.SessionServiceClient, v1connect.RunServiceClient) {
	t.Helper()
	mux := http.NewServeMux()
	sessionPath, sessionHandler := v1connect.NewSessionServiceHandler(sessions)
	mux.Handle(sessionPath, sessionHandler)
	runPath, runHandler := v1connect.NewRunServiceHandler(runs)
	mux.Handle(runPath, runHandler)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return v1connect.NewSessionServiceClient(srv.Client(), srv.URL),
		v1connect.NewRunServiceClient(srv.Client(), srv.URL)
}

// runEvents is one finished run with a single text message.
func runEvents() []*v1.RunEvent {
	ts := timestamppb.New(time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC))
	return []*v1.RunEvent{
		{Type: "STEP_STARTED", StepId: "m1", Attempt: "a1", Ts: ts},
		{Type: "TEXT_MESSAGE_START", StepId: "m1", Attempt: "a1", Ts: ts},
		{Type: "TEXT_MESSAGE_CONTENT", StepId: "m1", Attempt: "a1", PayloadJson: `{"delta":"hello"}`, Ts: ts},
		{Type: "TEXT_MESSAGE_END", StepId: "m1", Attempt: "a1", Ts: ts},
		{Type: "RUN_FINISHED", PayloadJson: `{"final":"hello"}`, Ts: timestamppb.New(ts.AsTime().Add(time.Second))},
	}
}

// testConfig is the dev identity every test uses.
func testConfig(api string) chat.Config {
	return chat.Config{API: api, Tenant: "dev", User: "dev", Session: "s-test"}
}

func TestChatSendsAttachmentsAndRendersRun(t *testing.T) {
	t.Chdir(t.TempDir())
	const csv = "region,amount\nnorth,1\n"
	if err := os.WriteFile("f.csv", []byte(csv), 0o600); err != nil {
		t.Fatalf("write attachment: %v", err)
	}

	sessions := &fakeSessions{}
	runs := &fakeRuns{events: runEvents()}
	sc, rc := newClients(t, sessions, runs)

	var out strings.Builder
	err := chat.Run(
		context.Background(),
		testConfig("http://api.test"),
		strings.NewReader("/attach f.csv\nhi\n/quit\n"),
		&out,
		sc,
		rc,
	)
	if err != nil {
		t.Fatalf("chat.Run: %v", err)
	}

	got, tenant, user := sessions.snapshot()
	if got == nil {
		t.Fatal("SendMessage was not called")
	}
	if got.GetMessage() != "hi" {
		t.Errorf("message = %q, want %q", got.GetMessage(), "hi")
	}
	if len(got.GetDevFiles()) != 1 {
		t.Fatalf("dev files = %d, want 1", len(got.GetDevFiles()))
	}
	if name := got.GetDevFiles()[0].GetName(); name != "f.csv" {
		t.Errorf("dev file name = %q, want %q", name, "f.csv")
	}
	if content := string(got.GetDevFiles()[0].GetContent()); content != csv {
		t.Errorf("dev file content = %q, want %q", content, csv)
	}
	if tenant != "dev" || user != "dev" {
		t.Errorf("headers = tenant %q user %q, want dev/dev", tenant, user)
	}

	for _, want := range []string{"agent> ", "done ·"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
}

func TestChatRunInProgressMessage(t *testing.T) {
	sessions := &fakeSessions{
		err: connect.NewError(connect.CodeFailedPrecondition, errors.New("run in progress")),
	}
	sc, rc := newClients(t, sessions, &fakeRuns{})

	var out strings.Builder
	if err := chat.Run(context.Background(), testConfig("http://api.test"),
		strings.NewReader("hi\n/quit\n"), &out, sc, rc); err != nil {
		t.Fatalf("chat.Run: %v", err)
	}

	const want = "a run is still in progress in this session — wait or /new"
	if !strings.Contains(out.String(), want) {
		t.Errorf("output lacks %q:\n%s", want, out.String())
	}
}

// sessionIDRe finds "session <id>" lines, including "new session <id>".
var sessionIDRe = regexp.MustCompile(`session (s-[0-9a-z]+)`)

func TestChatNewSessionChangesID(t *testing.T) {
	sessions := &fakeSessions{}
	sc, rc := newClients(t, sessions, &fakeRuns{})

	var out strings.Builder
	if err := chat.Run(context.Background(), testConfig("http://api.test"),
		strings.NewReader("/session\n/new\n/session\n"), &out, sc, rc); err != nil {
		t.Fatalf("chat.Run: %v", err)
	}

	ids := sessionIDRe.FindAllStringSubmatch(out.String(), -1)
	if len(ids) < 2 {
		t.Fatalf("output names fewer than two sessions:\n%s", out.String())
	}
	first, last := ids[0][1], ids[len(ids)-1][1]
	if first == last {
		t.Errorf("session id did not change: %q", first)
	}
}

func TestChatUnreachableAPI(t *testing.T) {
	// A server that is already closed is a port nothing listens on.
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	url := srv.URL
	srv.Close()

	var out strings.Builder
	err := chat.Run(context.Background(), testConfig(url),
		strings.NewReader("hi\n/quit\n"), &out,
		v1connect.NewSessionServiceClient(http.DefaultClient, url),
		v1connect.NewRunServiceClient(http.DefaultClient, url),
	)
	if err != nil {
		t.Fatalf("chat.Run: %v", err)
	}
	if !strings.Contains(out.String(), "cannot reach") {
		t.Errorf("output lacks the unreachable-API message:\n%s", out.String())
	}
}

func TestChatInterruptedRunReturnsToPrompt(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sessions := &fakeSessions{}
	runs := &fakeRuns{events: runEvents(), cancel: cancel}
	sc, rc := newClients(t, sessions, runs)

	var out strings.Builder
	done := make(chan error, 1)
	go func() {
		done <- chat.Run(ctx, testConfig("http://api.test"),
			strings.NewReader("hi\n/quit\n"), &out, sc, rc)
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("chat.Run: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("chat.Run did not return after the run was interrupted")
	}

	const want = "(stopped watching; the run continues on the server)"
	if !strings.Contains(out.String(), want) {
		t.Errorf("output lacks %q:\n%s", want, out.String())
	}
}

func TestChatRejectsInvalidRunID(t *testing.T) {
	sessions := &fakeSessions{runID: "not a run id"}
	sc, rc := newClients(t, sessions, &fakeRuns{})

	var out strings.Builder
	if err := chat.Run(context.Background(), testConfig("http://api.test"),
		strings.NewReader("hi\n/quit\n"), &out, sc, rc); err != nil {
		t.Fatalf("chat.Run: %v", err)
	}
	if !strings.Contains(out.String(), "invalid run ID") {
		t.Errorf("output lacks the invalid-run-ID message:\n%s", out.String())
	}
}

// TestModelCommand lists the allowlist, marks the current model and sends the
// chosen one with the following message. A name outside the list is refused
// with the allowed names, and does not change the model in use.
func TestModelCommand(t *testing.T) {
	sessions := &fakeSessions{
		models:       []string{"test-model", "glm"},
		defaultModel: "test-model",
	}
	sc, rc := newClients(t, sessions, &fakeRuns{events: runEvents()})

	var out strings.Builder
	err := chat.Run(context.Background(), testConfig("http://api.test"),
		strings.NewReader("/models\n/model not-a-model\n/model glm\nhi\n/quit\n"), &out, sc, rc)
	if err != nil {
		t.Fatalf("chat.Run: %v", err)
	}
	text := out.String()
	if !strings.Contains(text, "* test-model") {
		t.Errorf("output does not mark the default model:\n%s", text)
	}
	if !strings.Contains(text, "  glm") {
		t.Errorf("output does not list glm:\n%s", text)
	}
	if !strings.Contains(text, `unknown model "not-a-model"`) {
		t.Errorf("output does not refuse the unknown model:\n%s", text)
	}
	if !strings.Contains(text, "allowed: test-model, glm") {
		t.Errorf("output does not list the allowed models:\n%s", text)
	}

	got, _, _ := sessions.snapshot()
	if got == nil {
		t.Fatal("SendMessage was not called")
	}
	if got.GetModel() != "glm" {
		t.Errorf("requested model = %q, want %q", got.GetModel(), "glm")
	}
}

// TestCancelCommandCallsCancelRun cancels the run whose watch ended without a
// terminal event, which is the run /cancel is for.
func TestCancelCommandCallsCancelRun(t *testing.T) {
	sessions := &fakeSessions{}
	runs := &fakeRuns{events: []*v1.RunEvent{
		{Type: "TEXT_MESSAGE_CONTENT", PayloadJson: `{"delta":"hi"}`},
	}}
	sc, rc := newClients(t, sessions, runs)

	var out strings.Builder
	if err := chat.Run(context.Background(), testConfig("http://api.test"),
		strings.NewReader("hi\n/cancel\n/quit\n"), &out, sc, rc); err != nil {
		t.Fatalf("chat.Run: %v", err)
	}

	if got, want := runs.cancelledRuns(), []string{"r1"}; !slices.Equal(got, want) {
		t.Fatalf("CancelRun calls = %v, want %v", got, want)
	}
	if !strings.Contains(out.String(), "cancel requested for run r1") {
		t.Errorf("output lacks the cancel acknowledgement:\n%s", out.String())
	}
}

// TestChatInterruptOffersCancel proves Ctrl+C offers to cancel the running run
// and that answering yes sends CancelRun for it.
func TestChatInterruptOffersCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sessions := &fakeSessions{}
	runs := &fakeRuns{
		events: []*v1.RunEvent{{Type: "TEXT_MESSAGE_CONTENT", PayloadJson: `{"delta":"hi"}`}},
		cancel: cancel,
	}
	sc, rc := newClients(t, sessions, runs)

	var out strings.Builder
	done := make(chan error, 1)
	go func() {
		done <- chat.Run(ctx, testConfig("http://api.test"),
			strings.NewReader("hi\ny\n/quit\n"), &out, sc, rc)
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("chat.Run: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("chat.Run did not return after the run was interrupted")
	}

	if !strings.Contains(out.String(), "cancel the run? [y/N]") {
		t.Errorf("output does not offer to cancel the run:\n%s", out.String())
	}
	if got, want := runs.cancelledRuns(), []string{"r1"}; !slices.Equal(got, want) {
		t.Fatalf("CancelRun calls = %v, want %v", got, want)
	}
}

// TestChatRejectsInvalidSessionID verifies the CLI validates a session before
// building a request.
func TestChatRejectsInvalidSessionID(t *testing.T) {
	// Every ID the CLI sends reaches a Restate key, so it is validated here
	// before the request is built.
	cfg := testConfig("http://api.test")
	cfg.Session = "not a session id"
	var out strings.Builder
	err := chat.Run(context.Background(), cfg, strings.NewReader(""), &out,
		v1connect.NewSessionServiceClient(http.DefaultClient, cfg.API),
		v1connect.NewRunServiceClient(http.DefaultClient, cfg.API),
	)
	if !errors.Is(err, natsx.ErrInvalidID) {
		t.Fatalf("chat.Run error = %v, want %v", err, natsx.ErrInvalidID)
	}
}
