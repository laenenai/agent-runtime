package apigw_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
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

	threadsv1connect "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/threads/v1/v1connect"
	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1/agentruntimev1connect"
	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/agex"
	"github.com/laenenai/agent-runtime/internal/apigw"
	"github.com/laenenai/agent-runtime/internal/approvalstate"
	"github.com/laenenai/agent-runtime/internal/audit"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/authn/authtest"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/inputfetch"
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
	case agent.GateRunCancelInput:
		f.last.target = gi.RunID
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
	threads agentruntimev1connect.ThreadServiceClient
	app     threadsv1connect.ThreadServiceClient
	runs    agentruntimev1connect.RunServiceClient
	keys    keyring.KeyManager
}

// newClients mounts apigw.New behind an httptest server and returns Connect
// clients for both services. A development config is pointed at the shared test
// issuer, so every test that asks for DevAuth gets a working verifier without
// naming the JWKS URL itself.
func newClients(t *testing.T, cfg apigw.Config, js jetstream.JetStream, s apigw.ThreadSender) clients {
	t.Helper()
	if cfg.DevAuth && cfg.JWKSURL == "" {
		cfg.JWKSURL = testJWKSURL
		cfg.Issuer = authtest.DefaultIssuer
		cfg.Replay = authn.NewMemoryReplayCache()
	}
	if cfg.Keys == nil {
		cfg.Keys = testenv.Keys(t)
	}
	srv := httptest.NewServer(apigw.New(cfg, js, s))
	t.Cleanup(srv.Close)
	hc := srv.Client()
	return clients{
		threads: agentruntimev1connect.NewThreadServiceClient(hc, srv.URL),
		app:     threadsv1connect.NewThreadServiceClient(hc, srv.URL),
		runs:    agentruntimev1connect.NewRunServiceClient(hc, srv.URL),
		keys:    cfg.Keys,
	}
}

// userMessages is one user turn as the caller-held conversation sends it.
func userMessages(text string) []*v1.Message {
	return []*v1.Message{{Id: "m1", Role: "user", Content: text}}
}

// TestSendMessageValidatesMessages refuses a conversation the runtime cannot
// safely model, before the Thread object is asked to start a run.
func TestSendMessageValidatesMessages(t *testing.T) {
	t.Parallel()
	fs := &fakeSender{runID: "r1"}
	c := newClients(t, apigw.Config{DevAuth: true}, nil, fs) //nolint:contextcheck // the test helper builds an in-memory key manager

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
			_, err := c.threads.SendMessage(ctx, withDev(t, connect.NewRequest(&v1.SendMessageRequest{
				ThreadId: "s1",
				Messages: tt.messages,
			}), "t1"))
			if code := connect.CodeOf(err); code != connect.CodeInvalidArgument {
				t.Fatalf("code = %v, want InvalidArgument (err: %v)", code, err)
			}
			if got := fs.snapshot(); got.service != "" {
				t.Errorf("Thread was called for a refused conversation: %s/%s/%s", got.service, got.key, got.handler)
			}
		})
	}
}

// TestHistoryStructureValidation refuses a conversation whose tool-call graph is
// unsound. A caller owns its history, so it can hand back an orphaned result,
// two results for one call, or arguments that are not JSON; the runtime rejects
// all three before the history reaches a model that might answer with a 400.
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
			fs := &fakeSender{runID: "r1"}
			c := newClients(t, apigw.Config{DevAuth: true}, nil, fs) //nolint:contextcheck // the test helper builds an in-memory key manager

			_, err := c.threads.SendMessage(ctx, withDev(t, connect.NewRequest(&v1.SendMessageRequest{
				ThreadId: "s1",
				Messages: tt.messages,
			}), "t1"))
			if code := connect.CodeOf(err); code != connect.CodeInvalidArgument {
				t.Fatalf("code = %v, want InvalidArgument (err: %v)", code, err)
			}
			if got := fs.snapshot(); got.service != "" {
				t.Errorf("Thread was called for a refused history: %s/%s/%s", got.service, got.key, got.handler)
			}
		})
	}

	// A well-formed history with a matched tool result is still accepted, so the
	// check refuses the unsound graph rather than every tool message.
	t.Run("matched tool result", func(t *testing.T) {
		t.Parallel()
		fs := &fakeSender{runID: "r1"}
		c := newClients(t, apigw.Config{DevAuth: true}, nil, fs) //nolint:contextcheck // the test helper builds an in-memory key manager

		_, err := c.threads.SendMessage(ctx, withDev(t, connect.NewRequest(&v1.SendMessageRequest{
			ThreadId: "s1",
			Messages: []*v1.Message{
				{Id: "m1", Role: "user", Content: "hi"},
				{Id: "m2", Role: "assistant", ToolCalls: []*v1.ToolCall{
					{Id: "call_1", Name: "python", ArgumentsJson: `{"code":"print(1)"}`},
				}},
				{Id: "m3", Role: "tool", ToolCallId: "call_1", Content: "1"},
				{Id: "m4", Role: "user", Content: "thanks"},
			},
		}), "t1"))
		if err != nil {
			t.Fatalf("SendMessage: %v", err)
		}
		if got := fs.snapshot(); got.service != agent.ThreadGateServiceName {
			t.Errorf("ThreadGate was not called for a valid history: %s/%s/%s", got.service, got.key, got.handler)
		}
	})
}

func TestSendMessageStoresDevFiles(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	fs := &fakeSender{runID: "r1"}
	c := newClients(t, apigw.Config{DevAuth: true}, js, fs)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	res, err := c.threads.SendMessage(ctx, withDev(t, connect.NewRequest(&v1.SendMessageRequest{
		ThreadId: "s1",
		Messages: userMessages("count rows"),
		DevFiles: []*v1.DevFile{{Name: "../../etc/data.csv", Content: []byte("a\n1\n")}},
	}), "t1"))
	if err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	if res.Msg.RunId != "r1" {
		t.Errorf("run id = %q, want %q", res.Msg.RunId, "r1")
	}

	got := fs.snapshot()
	wantKey := agent.ThreadKey(tenancy.KeyFor(authtest.DefaultIssuer, "t1"), "s1")
	if got.service != agent.ThreadGateServiceName || got.key != "" || got.target != wantKey || got.handler != "Send" {
		t.Errorf("call = %s/%s/%s for %s, want ThreadGate//Send for %s", got.service, got.key, got.handler, got.target, wantKey)
	}
	if len(got.in.Messages) != 1 || got.in.Messages[0].Content != "count rows" {
		t.Errorf("messages = %+v, want one user message %q", got.in.Messages, "count rows")
	}
	if len(got.in.Files) != 1 {
		t.Fatalf("files = %d, want 1", len(got.in.Files))
	}
	file := got.in.Files[0]
	if file.Path != "data.csv" {
		t.Errorf("file path = %q, want %q", file.Path, "data.csv")
	}
	if !strings.HasPrefix(file.ObjectKey, "uploads/s1/") || !strings.HasSuffix(file.ObjectKey, "/data.csv") {
		t.Errorf("object key = %q, want uploads/s1/<random>/data.csv", file.ObjectKey)
	}

	store, err := natsx.WorkspaceBucket(ctx, js, testTenantKey("t1"), c.keys)
	if err != nil {
		t.Fatalf("workspace bucket ws-t1: %v", err)
	}
	content, err := readWorkspaceObject(ctx, store, testTenantKey("t1"), "s1", file.ObjectKey)
	if err != nil {
		t.Fatalf("get %q: %v", file.ObjectKey, err)
	}
	if content != "a\n1\n" {
		t.Errorf("stored content = %q, want %q", content, "a\n1\n")
	}
}

func TestAuthAndValidation(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	fs := &fakeSender{runID: "r1"}
	dev := newClients(t, apigw.Config{DevAuth: true}, js, fs)
	noAuth := newClients(t, apigw.Config{}, js, fs)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	tests := []struct {
		name string
		run  func() error
		want connect.Code
	}{
		{
			name: "dev auth disabled",
			run: func() error {
				_, err := noAuth.threads.SendMessage(ctx, withDev(t, connect.NewRequest(&v1.SendMessageRequest{
					ThreadId: "s1", Messages: userMessages("hi"),
				}), "t1"))
				return err
			},
			want: connect.CodeUnauthenticated,
		},
		{
			name: "no run token",
			run: func() error {
				_, err := dev.threads.SendMessage(ctx, connect.NewRequest(&v1.SendMessageRequest{
					ThreadId: "s1", Messages: userMessages("hi"),
				}))
				return err
			},
			want: connect.CodeUnauthenticated,
		},
		{
			name: "the token's thread is not an identifier",
			run: func() error {
				// The gateway no longer reads thread_id from the request, so an
				// unusable thread can only arrive in the token, and the verifier
				// refuses that token before a run starts.
				_, err := dev.threads.SendMessage(ctx, withBearer(connect.NewRequest(&v1.SendMessageRequest{
					ThreadId: "a.b", Messages: userMessages("hi"),
				}), tokenFor(t, "t1", "a.b")))
				return err
			},
			want: connect.CodeUnauthenticated,
		},
		{
			name: "cancel an invalid run id",
			run: func() error {
				_, err := dev.runs.CancelRun(ctx, withDev(t, connect.NewRequest(&v1.CancelRunRequest{
					RunId: "a.b",
				}), "t1"))
				return err
			},
			want: connect.CodeInvalidArgument,
		},
		{
			name: "invalid tenant",
			run: func() error {
				// A tenant the verifier refuses is a refused token, not a
				// refused message: nothing downstream ever sees the value.
				_, err := dev.threads.SendMessage(ctx, withBearer(connect.NewRequest(&v1.SendMessageRequest{
					ThreadId: "s1", Messages: userMessages("hi"),
				}), tokenFor(t, "x*y", "s1")))
				return err
			},
			want: connect.CodeUnauthenticated,
		},
		{
			name: "dev file escapes the workspace",
			run: func() error {
				_, err := dev.threads.SendMessage(ctx, withDev(t, connect.NewRequest(&v1.SendMessageRequest{
					ThreadId: "s1", Messages: userMessages("hi"),
					DevFiles: []*v1.DevFile{{Name: "..", Content: []byte("x")}},
				}), "t1"))
				return err
			},
			want: connect.CodeInvalidArgument,
		},
		{
			name: "dev files exceed the cap",
			run: func() error {
				_, err := dev.threads.SendMessage(ctx, withDev(t, connect.NewRequest(&v1.SendMessageRequest{
					ThreadId: "s1", Messages: userMessages("hi"),
					DevFiles: []*v1.DevFile{
						{Name: "a.csv", Content: make([]byte, 6<<20)},
						{Name: "b.csv", Content: make([]byte, 5<<20)},
					},
				}), "t1"))
				return err
			},
			want: connect.CodeResourceExhausted,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.run()
			if got := connect.CodeOf(err); got != tt.want {
				t.Fatalf("code = %v, want %v (err: %v)", got, tt.want, err)
			}
		})
	}
}

func TestRunInProgress(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	fs := &fakeSender{err: &restatex.HTTPError{Status: 409}}
	c := newClients(t, apigw.Config{DevAuth: true}, js, fs)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	_, err := c.threads.SendMessage(ctx, withDev(t, connect.NewRequest(&v1.SendMessageRequest{
		ThreadId: "s1", Messages: userMessages("hi"),
	}), "t1"))
	if got := connect.CodeOf(err); got != connect.CodeFailedPrecondition {
		t.Fatalf("code = %v, want FailedPrecondition (err: %v)", got, err)
	}
	if !strings.Contains(err.Error(), "run in progress") {
		t.Fatalf("error %q does not name the run in progress", err)
	}
}

// TestSendMessageRejectsUnknownModel proves the gateway refuses a model that is
// not on the allowlist before a run is started, and that its message lists the
// models the caller may use.
func TestSendMessageRejectsUnknownModel(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	fs := &fakeSender{runID: "r1"}
	c := newClients(t, apigw.Config{
		DevAuth:      true,
		Models:       []string{"test-model", "glm"},
		DefaultModel: "test-model",
	}, js, fs)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	_, err := c.threads.SendMessage(ctx, withDev(t, connect.NewRequest(&v1.SendMessageRequest{
		ThreadId: "s1",
		Messages: userMessages("hi"),
		Model:    "not-a-model",
	}), "t1"))
	if got := connect.CodeOf(err); got != connect.CodeInvalidArgument {
		t.Fatalf("code = %v, want InvalidArgument (err: %v)", got, err)
	}
	for _, want := range []string{"test-model", "glm"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not list the allowed model %q", err, want)
		}
	}
	if got := fs.snapshot(); got.service != "" {
		t.Errorf("Thread was called for a refused model: %s/%s/%s", got.service, got.key, got.handler)
	}
}

func TestListModels(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	c := newClients(t, apigw.Config{
		DevAuth:      true,
		Models:       []string{"test-model", "glm"},
		DefaultModel: "test-model",
	}, js, &fakeSender{})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	res, err := c.threads.ListModels(ctx, withDev(t, connect.NewRequest(&v1.ListModelsRequest{}), "t1"))
	if err != nil {
		t.Fatalf("ListModels: %v", err)
	}
	if got, want := res.Msg.GetModels(), []string{"test-model", "glm"}; !slices.Equal(got, want) {
		t.Errorf("models = %v, want %v", got, want)
	}
	if res.Msg.GetDefaultModel() != "test-model" {
		t.Errorf("default model = %q, want %q", res.Msg.GetDefaultModel(), "test-model")
	}
}

// TestCancelRunCallsWorkflow proves a run in the caller's tenant is cancelled
// through the workflow's Cancel handler, reached through RunGate/Cancel.
func TestCancelRunCallsWorkflow(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	fs := &fakeSender{}
	c := newClients(t, apigw.Config{DevAuth: true}, js, fs)
	publishAll(t, events.NewPublisher(js), "t1", "r1", events.RunStarted)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if _, err := c.runs.CancelRun(ctx, withDev(t, connect.NewRequest(&v1.CancelRunRequest{
		RunId: "r1",
	}), "t1")); err != nil {
		t.Fatalf("CancelRun: %v", err)
	}
	got := fs.snapshot()
	// R3 Task 16g: through the signed RunGate, naming the run in its input.
	if got.service != agent.RunGateServiceName || got.key != "" || got.handler != "Cancel" || got.target != "r1" {
		t.Errorf("call = %s/%s/%s for %q, want RunGate//Cancel for r1", got.service, got.key, got.handler, got.target)
	}
}

// TestCancelRunErrorAnswers (R3 Task 16i, M1 and M4) maps Run/Cancel's
// refusals onto their own Connect answers instead of a generic Unavailable:
// a held run a continuation or its expiry decided first (409) is
// FailedPrecondition "no longer held", so the caller knows the cancel lost; an
// invalid run record (422) is Internal with its own text; an unknown run is
// NotFound; anything else stays Unavailable. No ingress body is forwarded.
func TestCancelRunErrorAnswers(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	cases := []struct {
		status int
		code   connect.Code
		text   string
	}{
		{http.StatusConflict, connect.CodeFailedPrecondition, "no longer held"},
		{http.StatusUnprocessableEntity, connect.CodeInternal, "run record is invalid"},
		{http.StatusNotFound, connect.CodeNotFound, ""},
		{http.StatusServiceUnavailable, connect.CodeUnavailable, ""},
	}
	for _, tc := range cases {
		fs := &fakeSender{err: &restatex.HTTPError{Status: tc.status, Body: "secret-ingress-body"}}
		c := newClients(t, apigw.Config{DevAuth: true}, js, fs)
		run := fmt.Sprintf("r%d", tc.status)
		publishAll(t, events.NewPublisher(js), "t1", run, events.RunStarted)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		_, err := c.runs.CancelRun(ctx, withDev(t, connect.NewRequest(&v1.CancelRunRequest{RunId: run}), "t1"))
		cancel()
		if code := connect.CodeOf(err); code != tc.code {
			t.Errorf("ingress %d: code = %v (err %v), want %v", tc.status, code, err, tc.code)
		}
		if tc.text != "" && (err == nil || !strings.Contains(err.Error(), tc.text)) {
			t.Errorf("ingress %d: error = %v, want it to say %q", tc.status, err, tc.text)
		}
		if err != nil && strings.Contains(err.Error(), "secret-ingress-body") {
			t.Errorf("ingress %d: error %v forwards the ingress body", tc.status, err)
		}
	}
}

// TestCancelRunOtherTenantNotFound proves the owner check is the run's first
// event: another tenant's CancelRun learns nothing and cancels nothing.
func TestCancelRunOtherTenantNotFound(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	fs := &fakeSender{}
	c := newClients(t, apigw.Config{DevAuth: true}, js, fs)
	publishAll(t, events.NewPublisher(js), "t1", "r1", events.RunStarted)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	_, err := c.runs.CancelRun(ctx, withDev(t, connect.NewRequest(&v1.CancelRunRequest{
		RunId: "r1",
	}), "t2"))
	if code := connect.CodeOf(err); code != connect.CodeNotFound {
		t.Fatalf("code = %v, want NotFound (err: %v)", code, err)
	}
	if got := fs.snapshot(); got.service != "" {
		t.Errorf("CancelRun reached the workflow for another tenant: %s/%s/%s", got.service, got.key, got.handler)
	}
}

// TestCancelRunUnknownRunNotFound proves a run with no events is refused
// instead of being handed to the workflow as if it were the caller's.
func TestCancelRunUnknownRunNotFound(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	fs := &fakeSender{}
	c := newClients(t, apigw.Config{DevAuth: true}, js, fs)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	_, err := c.runs.CancelRun(ctx, withDev(t, connect.NewRequest(&v1.CancelRunRequest{
		RunId: "r404",
	}), "t1"))
	if code := connect.CodeOf(err); code != connect.CodeNotFound {
		t.Fatalf("code = %v, want NotFound (err: %v)", code, err)
	}
	if got := fs.snapshot(); got.service != "" {
		t.Errorf("CancelRun reached the workflow for an unknown run: %s/%s/%s", got.service, got.key, got.handler)
	}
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

// TestEndThread proves the gateway asks the caller's own Thread object to end
// the thread.
func TestEndThread(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	fs := &fakeSender{}
	c := newClients(t, apigw.Config{DevAuth: true}, js, fs)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if _, err := c.threads.EndThread(ctx, withDev(t, connect.NewRequest(&v1.EndThreadRequest{
		ThreadId: "s1",
	}), "t1")); err != nil {
		t.Fatalf("EndThread: %v", err)
	}
	got := fs.snapshot()
	wantKey := agent.ThreadKey(tenancy.KeyFor(authtest.DefaultIssuer, "t1"), "s1")
	if got.service != agent.ThreadGateServiceName || got.key != "" || got.target != wantKey || got.handler != "End" {
		t.Errorf("call = %s/%s/%s for %s, want ThreadGate//End for %s", got.service, got.key, got.handler, got.target, wantKey)
	}
}

// TestGetArtifactStreams streams one exported file, with the first chunk
// carrying the total size and the base name.
func TestGetArtifactStreams(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	c := newClients(t, apigw.Config{DevAuth: true}, js, &fakeSender{})
	publishAll(t, events.NewPublisher(js), "t1", "r1", events.RunStarted)
	putArtifact(t, js, c.keys, testTenantKey("t1"), "artifacts/th1/r1/out/a.txt", "hello")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stream, err := c.threads.GetArtifact(ctx, withDev(t, connect.NewRequest(&v1.GetArtifactRequest{
		ThreadId: "th1",
		RunId:    "r1",
		Path:     "out/a.txt",
	}), "t1"))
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
	c := newClients(t, apigw.Config{DevAuth: true}, js, &fakeSender{})
	putArtifact(t, js, c.keys, testTenantKey("t1"), "artifacts/th1/r1/out/a.txt", "first")
	time.Sleep(10 * time.Millisecond)
	putArtifact(t, js, c.keys, testTenantKey("t1"), "artifacts/th1/r2/out/a.txt", "second")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stream, err := c.threads.GetArtifact(ctx, withDev(t, connect.NewRequest(&v1.GetArtifactRequest{
		ThreadId: "th1",
		Path:     "out/a.txt",
	}), "t1"))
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
	c := newClients(t, apigw.Config{DevAuth: true}, js, &fakeSender{})
	publishAll(t, events.NewPublisher(js), "t1", "r1", events.RunStarted)
	putArtifact(t, js, c.keys, testTenantKey("t1"), "artifacts/th1/r1/out/deck.pdf", "pdf")
	putArtifact(t, js, c.keys, testTenantKey("t1"), "artifacts/th1/r1/out/notes.txt", "notes")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	for _, runID := range []string{"", "r1"} {
		stream, err := c.threads.GetArtifact(ctx, withDev(t, connect.NewRequest(&v1.GetArtifactRequest{
			ThreadId: "th1",
			RunId:    runID,
			Path:     "deck.pdf",
		}), "t1"))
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
	c := newClients(t, apigw.Config{DevAuth: true}, js, &fakeSender{})
	putArtifact(t, js, c.keys, testTenantKey("t1"), "artifacts/th1/r1/out/deck.pdf", "first")
	time.Sleep(10 * time.Millisecond)
	putArtifact(t, js, c.keys, testTenantKey("t1"), "artifacts/th1/r1/final/deck.pdf", "second")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	stream, err := c.threads.GetArtifact(ctx, withDev(t, connect.NewRequest(&v1.GetArtifactRequest{
		ThreadId: "th1",
		Path:     "deck.pdf",
	}), "t1"))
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
	c := newClients(t, apigw.Config{DevAuth: true}, js, &fakeSender{})
	putArtifact(t, js, c.keys, testTenantKey("t1"), "artifacts/th1/r1/out/a.txt", "mine")
	putArtifact(t, js, c.keys, testTenantKey("t1"), "artifacts/th2/r1/out/deck.pdf", "secret")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	stream, err := c.threads.GetArtifact(ctx, withDev(t, connect.NewRequest(&v1.GetArtifactRequest{
		ThreadId: "th1",
		Path:     "deck.pdf",
	}), "t1"))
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
	c := newClients(t, apigw.Config{DevAuth: true}, js, &fakeSender{})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, p := range []string{"../x", "/etc/passwd", "a/../../x", "", "a//b"} {
		stream, err := c.threads.GetArtifact(ctx, withDev(t, connect.NewRequest(&v1.GetArtifactRequest{
			ThreadId: "th1",
			Path:     p,
		}), "t1"))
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
	c := newClients(t, apigw.Config{DevAuth: true}, js, &fakeSender{})
	publishAll(t, events.NewPublisher(js), "t1", "r1", events.RunStarted)
	putArtifact(t, js, c.keys, testTenantKey("t1"), "artifacts/other/r1/out/a.txt", "secret")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stream, err := c.threads.GetArtifact(ctx, withDev(t, connect.NewRequest(&v1.GetArtifactRequest{
		ThreadId: "th1",
		RunId:    "r1",
		Path:     "out/a.txt",
	}), "t1"))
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
	c := newClients(t, apigw.Config{DevAuth: true}, js, &fakeSender{})
	publishAll(t, events.NewPublisher(js), "t1", "r1", events.RunStarted)
	putArtifact(t, js, c.keys, testTenantKey("t1"), "artifacts/th1/r1/out/a.txt", "secret")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stream, err := c.threads.GetArtifact(ctx, withDev(t, connect.NewRequest(&v1.GetArtifactRequest{
		ThreadId: "th1",
		RunId:    "r1",
		Path:     "out/a.txt",
	}), "t2"))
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

// TestSendMessageInputErrorCodes pins the mapping from each inputfetch Kind to
// the Connect code a caller sees, and that the message is exactly the typed
// error's text: the file's name, never the URL.
func TestSendMessageInputErrorCodes(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	keys := testenv.Keys(t)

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
			file: &v1.InputFile{Name: "../x", Url: srv.URL + "/hash"},
			want: connect.CodeInvalidArgument,
			msg:  `input "../x": invalid file name`,
		},
		{
			name: "host not allowed",
			file: &v1.InputFile{Name: "a.txt", Url: "https://evil.example/x"},
			want: connect.CodeInvalidArgument,
			msg:  `input "a.txt": host not allowed`,
		},
		{
			name: "refused",
			file: &v1.InputFile{Name: "a.txt", Url: srv.URL + "/refused"},
			want: connect.CodeFailedPrecondition,
			msg:  `input "a.txt": the link was refused or has expired`,
		},
		{
			name: "too large",
			file: &v1.InputFile{Name: "a.txt", Url: srv.URL + "/large"},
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
			file: &v1.InputFile{Name: "a.txt", Url: srv.URL + "/unavailable"},
			want: connect.CodeUnavailable,
			msg:  `input "a.txt": could not be downloaded`,
		},
		{
			name: "undecryptable",
			file: &v1.InputFile{Name: "a.txt", Url: srv.URL + "/encrypted"},
			want: connect.CodeInvalidArgument,
			msg:  `input "a.txt": cannot be decrypted`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := &fakeSender{runID: "r1"}
			c := newClients(t, apigw.Config{DevAuth: true, Inputs: inputs, Keys: keys}, js, fs)

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_, err := c.threads.SendMessage(ctx, withDev(t, connect.NewRequest(&v1.SendMessageRequest{
				ThreadId:   "s1",
				Messages:   userMessages("read it"),
				InputFiles: []*v1.InputFile{tt.file},
			}), "t1"))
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
			if got := fs.snapshot(); got.service != "" {
				t.Errorf("Thread was called for a refused input: %s/%s/%s", got.service, got.key, got.handler)
			}
		})
	}
}

// TestSendMessageInputFailureStartsNoRun proves a failed intake is atomic
// across the request: the first file's object is deleted, no run is started and
// nothing remains under the thread's upload prefix.
func TestSendMessageInputFailureStartsNoRun(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	keys := testenv.Keys(t)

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

	fs := &fakeSender{runID: "r1"}
	c := newClients(t, apigw.Config{DevAuth: true, Inputs: inputs, Keys: keys}, js, fs)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err = c.threads.SendMessage(ctx, withDev(t, connect.NewRequest(&v1.SendMessageRequest{
		ThreadId: "s1",
		Messages: userMessages("read both"),
		InputFiles: []*v1.InputFile{
			{Name: "first.txt", Url: srv.URL + "/first"},
			{Name: "second.txt", Url: srv.URL + "/boom"},
		},
	}), "t1"))
	if got := connect.CodeOf(err); got != connect.CodeUnavailable {
		t.Fatalf("code = %v, want Unavailable (err: %v)", got, err)
	}
	if got := fs.snapshot(); got.service != "" {
		t.Errorf("Thread was called despite a failed input: %s/%s/%s", got.service, got.key, got.handler)
	}

	store, err := natsx.WorkspaceBucket(ctx, js, testTenantKey("t1"), c.keys)
	if err != nil {
		t.Fatalf("workspace bucket: %v", err)
	}
	infos, err := store.List(ctx, testTenantKey("t1"))
	if err != nil {
		t.Fatalf("list the workspace: %v", err)
	}
	for _, info := range infos {
		if strings.HasPrefix(info.Name, "uploads/s1/") {
			t.Errorf("refused intake left object %q staged", info.Name)
		}
	}
}

// TestSendMessageDuplicateNamesAcrossDevAndInputFiles proves the two file lists
// share one namespace: a duplicate is refused before the object store or the
// network is touched.
func TestSendMessageDuplicateNamesAcrossDevAndInputFiles(t *testing.T) {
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

	fs := &fakeSender{runID: "r1"}
	c := newClients(t, apigw.Config{DevAuth: true, Inputs: inputs, Keys: testenv.Keys(t)}, js, fs)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err = c.threads.SendMessage(ctx, withDev(t, connect.NewRequest(&v1.SendMessageRequest{
		ThreadId: "s1",
		Messages: userMessages("read it"),
		DevFiles: []*v1.DevFile{{Name: "../../data.csv", Content: []byte("inline")}},
		InputFiles: []*v1.InputFile{
			{Name: "data.csv", Url: srv.URL + "/data.csv"},
		},
	}), "t1"))
	if got := connect.CodeOf(err); got != connect.CodeInvalidArgument {
		t.Fatalf("code = %v, want InvalidArgument (err: %v)", got, err)
	}
	if got := fetches.Load(); got != 0 {
		t.Errorf("the duplicate was fetched %d times, want none", got)
	}
	if got := fs.snapshot(); got.service != "" {
		t.Errorf("Thread was called for a duplicate name: %s/%s/%s", got.service, got.key, got.handler)
	}
}

// TestAuditInputRecord proves a successful intake publishes exactly one record
// on audit.<tenant key>.input with each file's name, size and plaintext SHA-256,
// and that neither the URL nor its host reaches the record.
func TestAuditInputRecord(t *testing.T) {
	t.Parallel()
	const marker = "SECRETMARKER-audit"
	body := []byte("audit input body\n")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(body)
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

	_, js := testenv.NATS(t)
	fs := &fakeSender{runID: "r1"}
	c := newClients(t, apigw.Config{DevAuth: true, Inputs: inputs, Keys: testenv.Keys(t)}, js, fs)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := c.threads.SendMessage(ctx, withDev(t, connect.NewRequest(&v1.SendMessageRequest{
		ThreadId: "s1",
		Messages: userMessages("read it"),
		InputFiles: []*v1.InputFile{{
			Name: "report.txt",
			Url:  srv.URL + "/report.txt?token=" + marker,
		}},
	}), "t1")); err != nil {
		t.Fatalf("SendMessage: %v", err)
	}

	stream, err := js.Stream(ctx, natsx.StreamAuditEvents)
	if err != nil {
		t.Fatalf("audit stream: %v", err)
	}
	info, err := stream.Info(ctx)
	if err != nil {
		t.Fatalf("audit stream info: %v", err)
	}
	wantKey := tenancy.KeyFor(authtest.DefaultIssuer, "t1")
	wantSubject := audit.InputSubject(wantKey)
	var found []json.RawMessage
	for seq := uint64(1); seq <= info.State.LastSeq; seq++ {
		msg, err := stream.GetMsg(ctx, seq)
		if err != nil {
			continue
		}
		if msg.Subject == wantSubject {
			found = append(found, json.RawMessage(msg.Data))
		}
	}
	if len(found) != 1 {
		t.Fatalf("%s holds %d records, want one", wantSubject, len(found))
	}

	var rec struct {
		TenantKey tenancy.Key `json:"tenant_key"`
		Thread    string      `json:"thread"`
		Run       string      `json:"run"`
		Files     []struct {
			Name   string `json:"name"`
			Size   int64  `json:"size"`
			SHA256 string `json:"sha256"`
		} `json:"files"`
	}
	if err := json.Unmarshal(found[0], &rec); err != nil {
		t.Fatalf("decode input record: %v", err)
	}
	if rec.TenantKey != wantKey || rec.Thread != "s1" || rec.Run != "r1" {
		t.Errorf("record identity = %s/%s/%s, want %s/s1/r1", rec.TenantKey, rec.Thread, rec.Run, wantKey)
	}
	if len(rec.Files) != 1 {
		t.Fatalf("files = %d, want one", len(rec.Files))
	}
	sum := sha256.Sum256(body)
	if rec.Files[0].Name != "report.txt" ||
		rec.Files[0].Size != int64(len(body)) ||
		rec.Files[0].SHA256 != hex.EncodeToString(sum[:]) {
		t.Errorf("file record = %+v, want report.txt/%d/%x", rec.Files[0], len(body), sum)
	}
	raw := string(found[0])
	for _, forbidden := range []string{marker, srv.URL, u.Hostname(), "token="} {
		if strings.Contains(raw, forbidden) {
			t.Errorf("input record contains %q: %s", forbidden, raw)
		}
	}
}

// TestLegacySendMessageLabelledLegacy proves the legacy run-token SendMessage
// starts its run with the reserved app label legacy and no model-key
// reference, so the run uses the deployment key and computes its tenancy tag
// with app legacy (TODO(R3 Task 12): removed with the legacy path).
func TestLegacySendMessageLabelledLegacy(t *testing.T) {
	t.Parallel()
	fs := &fakeSender{runID: "r1"}
	c := newClients(t, apigw.Config{DevAuth: true}, nil, fs) //nolint:contextcheck // the test helper builds an in-memory key manager

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := c.threads.SendMessage(ctx, withDev(t, connect.NewRequest(&v1.SendMessageRequest{
		ThreadId: "s1",
		Messages: userMessages("hello"),
	}), "t1")); err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	got := fs.snapshot()
	if got.in.AppName != telemetry.LegacyAppName() {
		t.Errorf("SendInput.AppName = %q, want legacy", got.in.AppName)
	}
	if got.in.LiteLLMKeyRef != "" {
		t.Errorf("SendInput.LiteLLMKeyRef = %q, want none: the legacy path uses the deployment key", got.in.LiteLLMKeyRef)
	}
}
