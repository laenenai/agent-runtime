package chat_test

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
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"filippo.io/age"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/laenenai/agent-runtime/internal/cli/chat"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/sdk/go/client"
	"github.com/laenenai/agent-runtime/sdk/go/core"
	threadsv1 "github.com/laenenai/agent-runtime/sdk/go/gen/laenenai/agentruntime/threads/v1"
	threadsv1connect "github.com/laenenai/agent-runtime/sdk/go/gen/laenenai/agentruntime/threads/v1/v1connect"
	v1 "github.com/laenenai/agent-runtime/sdk/go/gen/laenenai/agentruntime/v1"
	v1connect "github.com/laenenai/agent-runtime/sdk/go/gen/laenenai/agentruntime/v1/agentruntimev1connect"
)

// fakeAppThreads adapts fakeThreads to the App ThreadService, whose ListModels
// has its own request and response types.
type fakeAppThreads struct{ *fakeThreads }

// ListModels implements the App ThreadService's deployment-catalog call from
// the fake's model list. It records the Authorization header: the app path
// carries none.
func (f *fakeAppThreads) ListModels(
	_ context.Context,
	req *connect.Request[threadsv1.ListModelsRequest],
) (*connect.Response[threadsv1.ListModelsResponse], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listAuths = append(f.listAuths, req.Header().Get("Authorization"))
	if f.listErr != nil {
		return nil, f.listErr
	}
	models := make([]*threadsv1.ModelInfo, 0, len(f.models))
	for _, name := range f.models {
		models = append(models, &threadsv1.ModelInfo{
			Name:      name,
			Class:     threadsv1.ModelClass_MODEL_CLASS_LOCAL,
			Available: name != f.unavailable,
		})
	}
	return connect.NewResponse(&threadsv1.ListModelsResponse{
		Models:       models,
		DefaultModel: f.defaultModel,
	}), nil
}

// fakeThreads records every SendMessage request.
type fakeThreads struct {
	mu           sync.Mutex
	got          *v1.SendMessageRequest
	sends        []*v1.SendMessageRequest
	appGot       *threadsv1.SendMessageRequest
	appSends     []*threadsv1.SendMessageRequest
	auths        []string
	runID        string
	err          error
	models       []string
	defaultModel string
	listErr      error
	// unavailable is a model the catalog lists as not available.
	unavailable string
	listAuths   []string
	artifacts   map[string][]byte
	get         *v1.GetArtifactRequest
	getErr      error
	ended       []string
	endErr      error
	// createdSettings is every settings document CreateThread received.
	createdSettings []string
}

func (f *fakeThreads) SendMessage(
	_ context.Context,
	req *connect.Request[v1.SendMessageRequest],
) (*connect.Response[v1.SendMessageResponse], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.got = req.Msg
	f.sends = append(f.sends, req.Msg)
	f.auths = append(f.auths, req.Header().Get("Authorization"))
	if f.err != nil {
		return nil, f.err
	}
	runID := f.runID
	if runID == "" {
		runID = "r1"
	}
	return connect.NewResponse(&v1.SendMessageResponse{RunId: runID}), nil
}

// fakeAppThreads is the threads.v1 handler view of fakeThreads: it implements
// the app's SendMessage and ListModels and promotes the settings and shred
// handlers.
func (f *fakeAppThreads) SendMessage(
	_ context.Context,
	req *connect.Request[threadsv1.SendMessageRequest],
) (*connect.Response[threadsv1.SendMessageResponse], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.appGot = req.Msg
	f.appSends = append(f.appSends, req.Msg)
	f.auths = append(f.auths, req.Header().Get("Authorization"))
	if f.err != nil {
		return nil, f.err
	}
	runID := f.runID
	if runID == "" {
		runID = "r1"
	}
	return connect.NewResponse(&threadsv1.SendMessageResponse{RunId: runID}), nil
}

func (f *fakeThreads) ListModels(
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

func (f *fakeThreads) GetArtifact(
	_ context.Context,
	req *connect.Request[v1.GetArtifactRequest],
	stream *connect.ServerStream[v1.ArtifactChunk],
) error {
	f.mu.Lock()
	f.get = req.Msg
	f.mu.Unlock()
	if f.getErr != nil {
		return f.getErr
	}
	key := req.Msg.GetThreadId() + "/" + req.Msg.GetRunId() + "/" + req.Msg.GetPath()
	data, ok := f.artifacts[key]
	if !ok {
		return connect.NewError(connect.CodeNotFound, errors.New("artifact not found"))
	}
	const chunk = 3
	for i := 0; i < len(data); i += chunk {
		end := i + chunk
		if end > len(data) {
			end = len(data)
		}
		c := &v1.ArtifactChunk{Data: data[i:end]}
		if i == 0 {
			c.TotalSize = int64(len(data))
			c.Name = "a.txt"
		}
		if err := stream.Send(c); err != nil {
			return err
		}
	}
	return nil
}

func (f *fakeThreads) EndThread(
	_ context.Context,
	req *connect.Request[v1.EndThreadRequest],
) (*connect.Response[v1.EndThreadResponse], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ended = append(f.ended, req.Msg.GetThreadId())
	if f.endErr != nil {
		return nil, f.endErr
	}
	return connect.NewResponse(&v1.EndThreadResponse{}), nil
}

// CreateThread accepts the settings document artctl got from the dev issuer.
// It records it so a test can prove a new thread was registered before any
// message was sent.
func (f *fakeThreads) CreateThread(
	_ context.Context,
	req *connect.Request[threadsv1.CreateThreadRequest],
) (*connect.Response[threadsv1.CreateThreadResponse], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if req.Msg.GetSettings() == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("settings required"))
	}
	f.createdSettings = append(f.createdSettings, req.Msg.GetSettings())
	return connect.NewResponse(&threadsv1.CreateThreadResponse{
		ThreadId:        "s-test",
		SettingsVersion: 1,
	}), nil
}

func (f *fakeThreads) UpdateThreadSettings(
	context.Context,
	*connect.Request[threadsv1.UpdateThreadSettingsRequest],
) (*connect.Response[threadsv1.UpdateThreadSettingsResponse], error) {
	return nil, connect.NewError(connect.CodeUnimplemented, errors.New("not implemented"))
}

func (f *fakeThreads) ShredThread(
	context.Context,
	*connect.Request[threadsv1.ShredThreadRequest],
) (*connect.Response[threadsv1.ShredThreadResponse], error) {
	return nil, connect.NewError(connect.CodeUnimplemented, errors.New("not implemented"))
}

func (f *fakeThreads) ShredRun(
	context.Context,
	*connect.Request[threadsv1.ShredRunRequest],
) (*connect.Response[threadsv1.ShredRunResponse], error) {
	return nil, connect.NewError(connect.CodeUnimplemented, errors.New("not implemented"))
}

func (f *fakeThreads) created() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.createdSettings...)
}

func (f *fakeThreads) endedThreads() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.ended...)
}

func (f *fakeThreads) snapshot() (*threadsv1.SendMessageRequest, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.appGot, f.lastAuthLocked()
}

// lastAuthLocked is the Authorization header of the most recent send.
func (f *fakeThreads) lastAuthLocked() string {
	if len(f.auths) == 0 {
		return ""
	}
	return f.auths[len(f.auths)-1]
}

// authsSent returns the Authorization header of every send, in order.
func (f *fakeThreads) authsSent() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.auths...)
}

func (f *fakeThreads) sendRequests() []*threadsv1.SendMessageRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*threadsv1.SendMessageRequest(nil), f.appSends...)
}

// fakeRuns streams a fixed event list. When cancel is set it cancels the
// caller's context after the events, to behave like a viewer pressing Ctrl+C.
// It records every CancelRun request and every approval answer.
type fakeRuns struct {
	mu       sync.Mutex
	events   []*v1.RunEvent
	cancel   context.CancelFunc
	canceled []string
	answered []approvalAnswer
	// watchAuths is the Authorization header of every WatchRun; approveAuths
	// and appApprovals are every Approve's header and app_approval.
	watchAuths   []string
	approveAuths []string
	appApprovals []string
	// controls is every ApplyAppControl command; controlResult answers them.
	controls      []string
	controlResult v1.ApplyAppControlResponse_Result
	// requireConfirmation, when set, makes Approve refuse any other
	// confirmation the way the gateway does.
	requireConfirmation string
}

// approvalAnswer is one Approve call a test can inspect.
type approvalAnswer struct {
	runID        string
	approvalID   string
	approved     bool
	confirmation string
}

func (f *fakeRuns) WatchRun(
	ctx context.Context,
	req *connect.Request[v1.WatchRunRequest],
	stream *connect.ServerStream[v1.RunEvent],
) error {
	f.mu.Lock()
	f.watchAuths = append(f.watchAuths, req.Header().Get("Authorization"))
	f.mu.Unlock()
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

func (f *fakeRuns) GetRunStatus(
	context.Context,
	*connect.Request[v1.GetRunStatusRequest],
) (*connect.Response[v1.GetRunStatusResponse], error) {
	return nil, connect.NewError(connect.CodeUnimplemented, errors.New("not implemented"))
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

func (f *fakeRuns) Approve(
	_ context.Context,
	req *connect.Request[v1.ApproveRequest],
) (*connect.Response[v1.ApproveResponse], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.answered = append(f.answered, approvalAnswer{
		runID:        req.Msg.GetRunId(),
		approvalID:   req.Msg.GetApprovalId(),
		approved:     req.Msg.GetApproved(),
		confirmation: req.Msg.GetConfirmation(),
	})
	f.approveAuths = append(f.approveAuths, req.Header().Get("Authorization"))
	f.appApprovals = append(f.appApprovals, req.Msg.GetAppApproval())
	if want := f.requireConfirmation; want != "" && req.Msg.GetApproved() && req.Msg.GetConfirmation() != want {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("confirmation does not match"))
	}
	return connect.NewResponse(&v1.ApproveResponse{}), nil
}

func (f *fakeRuns) cancelledRuns() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.canceled...)
}

func (f *fakeRuns) controlCommands() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.controls...)
}

// fakeControl is the ControlService: it records ApplyAppControl commands on
// the test's fakeRuns.
type fakeControl struct {
	v1connect.UnimplementedControlServiceHandler
	runs *fakeRuns
}

func (f *fakeControl) ApplyAppControl(
	_ context.Context,
	req *connect.Request[v1.ApplyAppControlRequest],
) (*connect.Response[v1.ApplyAppControlResponse], error) {
	f.runs.mu.Lock()
	defer f.runs.mu.Unlock()
	f.runs.controls = append(f.runs.controls, req.Msg.GetCommand())
	result := f.runs.controlResult
	if result == v1.ApplyAppControlResponse_RESULT_UNSPECIFIED {
		result = v1.ApplyAppControlResponse_RESULT_APPLIED
	}
	return connect.NewResponse(&v1.ApplyAppControlResponse{Result: result}), nil
}

// issuerRequest is one request the shared test issuer answered.
type issuerRequest struct {
	path string
	body map[string]any
}

// issuerRecorder is what TestMain's issuer saw since the last newClients.
type issuerRecorder struct {
	mu       sync.Mutex
	requests []issuerRequest
}

var issuerLog issuerRecorder

func (l *issuerRecorder) reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.requests = nil
}

func (l *issuerRecorder) add(req issuerRequest) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.requests = append(l.requests, req)
}

// at returns the bodies of every request to path, in order.
func (l *issuerRecorder) at(path string) []map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []map[string]any
	for _, r := range l.requests {
		if r.path == path {
			out = append(out, r.body)
		}
	}
	return out
}

func (f *fakeRuns) answers() []approvalAnswer {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]approvalAnswer(nil), f.answered...)
}

// testIssuerURL is the token issuer TestMain serves. Every test that does not
// care about token fetching uses it through testConfig.
var testIssuerURL string

// TestMain runs one token issuer for the whole binary: starting a server per
// test would only repeat what TestChatFetchesTokenPerMessage examines.
func TestMain(m *testing.M) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != "/input" {
			var body map[string]any
			_ = json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&body)
			issuerLog.add(issuerRequest{path: r.URL.Path, body: body})
		}
		switch r.URL.Path {
		case "/settings":
			_, _ = io.WriteString(w, `{"settings":"test-settings","settings_version":1}`)
		case "/token":
			_, _ = io.WriteString(w, `{"token":"run-token","expires_in":900}`)
		case "/message":
			_, _ = io.WriteString(w, `{"token":"test-token","jti":"mjti-test","expires_in":900}`)
		case "/watch":
			_, _ = io.WriteString(w, `{"token":"watch-token","jti":"wjti","expires_in":60}`)
		case "/grant":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"url":       "https://s3.example/app-artifacts",
				"fields":    map[string]string{"key": "dev/s-test/grant/${filename}", "policy": "policy"},
				"max_bytes": 1 << 20,
				"expires":   time.Now().Add(time.Hour).UTC().Truncate(time.Second),
				"recipient": "age1testrecipient",
				"identity":  "AGE-SECRET-KEY-TEST",
			})
		case "/approval":
			_, _ = io.WriteString(w, `{"token":"approval-token","jti":"ajti","expires_in":300}`)
		case "/control":
			_, _ = io.WriteString(w, `{"token":"control-token","jti":"cjti","expires_in":300}`)
		case "/input":
			body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
			if err != nil {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			name := r.URL.Query().Get("name")
			sum := sha256.Sum256(body)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"name":   name,
				"url":    "http://127.0.0.1:18333/app-artifacts/inputs/x/" + name,
				"sha256": hex.EncodeToString(sum[:]),
			})
		default:
			http.NotFound(w, r)
		}
	}))
	testIssuerURL = srv.URL
	code := m.Run()
	srv.Close()
	os.Exit(code)
}

// fakeIssuer is a dev issuer that hands out a distinct token per request and
// records every request body, so a test can prove the CLI asks per message.
type fakeIssuer struct {
	mu       sync.Mutex
	requests []chatMessageRequest
	settings int
	grant    *chatGrantResponse
}

// chatGrantResponse is the body the CLI expects from POST /grant.
type chatGrantResponse struct {
	URL       string            `json:"url"`
	Fields    map[string]string `json:"fields"`
	MaxBytes  int64             `json:"max_bytes"`
	Expires   time.Time         `json:"expires"`
	Recipient string            `json:"recipient"`
	Identity  string            `json:"identity"`
}

// chatMessageRequest is the body the CLI posts to POST /message. It mirrors the
// dev issuer's contract without importing it, which keeps this a CLI test.
type chatMessageRequest struct {
	User            string `json:"user"`
	Tenant          string `json:"tenant"`
	Space           string `json:"space"`
	Thread          string `json:"thread"`
	SettingsVersion uint64 `json:"settings_version"`
	Inputs          string `json:"inputs"`
	Messages        string `json:"messages"`
	Outputs         string `json:"outputs"`
}

// start serves the issuer on a fresh httptest server.
func (f *fakeIssuer) start(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/settings":
			f.mu.Lock()
			f.settings++
			f.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"settings":         "test-settings",
				"settings_version": 1,
			})
		case "/message":
			var body chatMessageRequest
			if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&body); err != nil {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			f.mu.Lock()
			f.requests = append(f.requests, body)
			n := len(f.requests)
			f.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"token":      fmt.Sprintf("token-%d", n),
				"expires_in": 900,
			})
		case "/watch":
			_, _ = io.WriteString(w, `{"token":"watch-token","jti":"wjti","expires_in":60}`)
		case "/grant":
			f.mu.Lock()
			grant := f.grant
			f.mu.Unlock()
			if grant == nil {
				grant = &chatGrantResponse{
					URL:       "https://s3.example/app-artifacts",
					Fields:    map[string]string{"key": "dev/s-test/grant/${filename}", "policy": "policy"},
					MaxBytes:  1 << 20,
					Expires:   time.Now().Add(time.Hour).UTC().Truncate(time.Second),
					Recipient: "age1testrecipient",
					Identity:  "AGE-SECRET-KEY-TEST",
				}
			}
			_ = json.NewEncoder(w).Encode(grant)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// requested returns the message-token bodies the CLI sent, in order.
func (f *fakeIssuer) requested() []chatMessageRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]chatMessageRequest(nil), f.requests...)
}

func (f *fakeIssuer) settingsRequests() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.settings
}

// TestChatFetchesTokenPerMessage proves the CLI asks the issuer for a fresh
// message token for every message it sends, and that each request carries the
// thread, tenant, space and settings version the token must prove. One token per message is a
// correctness requirement, not a nicety: the gateway records every jti, so a
// reused token is a replay.
func TestChatFetchesTokenPerMessage(t *testing.T) {
	threads := &fakeThreads{}
	testIssuer := &fakeIssuer{}
	apiIssuer := testIssuer.start(t)
	cl := newClients(t, threads, &fakeRuns{events: runEvents()})

	cfg := testConfig("http://api.test")
	cfg.Issuer = apiIssuer

	var out strings.Builder
	if err := chat.Run(context.Background(), cfg,
		strings.NewReader("hi\nagain\n/quit\n"), &out, cl); err != nil {
		t.Fatalf("chat.Run: %v", err)
	}

	if got := len(threads.sendRequests()); got != 2 {
		t.Fatalf("SendMessage calls = %d, want 2", got)
	}
	auths := threads.authsSent()
	if len(auths) != 2 {
		t.Fatalf("authorization headers = %d, want 2", len(auths))
	}
	if auths[0] == "" || auths[1] == "" {
		t.Fatalf("a message was sent without a token: %q", auths)
	}
	if auths[0] == auths[1] {
		t.Errorf("both messages used the token %q, want a fresh one per message", auths[0])
	}
	for _, auth := range auths {
		if !strings.HasPrefix(auth, "Bearer ") {
			t.Errorf("authorization = %q, want a Bearer token", auth)
		}
	}

	requests := testIssuer.requested()
	if len(requests) < 2 {
		t.Fatalf("token requests = %d, want at least one per message", len(requests))
	}
	for _, r := range requests {
		if r.Tenant != "dev" || r.Space != "space1" || r.User != "dev" {
			t.Errorf("message-token request identity = %+v, want dev/space1/dev", r)
		}
		if r.Thread != "s-test" {
			t.Errorf("message-token request thread = %q, want s-test", r.Thread)
		}
		if r.SettingsVersion != 1 {
			t.Errorf("message-token settings_version = %d, want 1", r.SettingsVersion)
		}
	}
	// The thread already exists, so the CLI must not create it again.
	if got := testIssuer.settingsRequests(); got != 0 {
		t.Errorf("settings requests = %d, want 0 for an existing thread", got)
	}
	if out.Len() == 0 {
		t.Error("the REPL wrote nothing")
	}
}

// TestChatSendsMessagesDigest proves each message token request carries the
// messages digest of the messages the matching SendMessage carries.
func TestChatSendsMessagesDigest(t *testing.T) {
	t.Chdir(t.TempDir())
	threads := &fakeThreads{}
	testIssuer := &fakeIssuer{}
	cl := newClients(t, threads, &fakeRuns{events: runEvents()})
	cfg := testConfig("http://api.test")
	cfg.Issuer = testIssuer.start(t)

	var out strings.Builder
	if err := chat.Run(context.Background(), cfg,
		strings.NewReader("hi\nagain\n/quit\n"), &out, cl); err != nil {
		t.Fatalf("chat.Run: %v", err)
	}
	requests := testIssuer.requested()
	sends := threads.sendRequests()
	if len(requests) != len(sends) || len(requests) == 0 {
		t.Fatalf("token requests = %d, sends = %d, want equal and non-zero", len(requests), len(sends))
	}
	for i := range sends {
		messages := make([]core.DigestMessage, 0, len(sends[i].GetMessages()))
		for _, m := range sends[i].GetMessages() {
			dm := core.DigestMessage{
				ID:         m.GetId(),
				Role:       m.GetRole(),
				Content:    m.GetContent(),
				ToolCallID: m.GetToolCallId(),
				Label:      m.GetLabel(),
			}
			dm.ToolCalls = make([]core.ToolCall, 0, len(m.GetToolCalls()))
			for _, call := range m.GetToolCalls() {
				dm.ToolCalls = append(dm.ToolCalls, core.ToolCall{
					ID:            call.GetId(),
					Name:          call.GetName(),
					ArgumentsJSON: call.GetArgumentsJson(),
				})
			}
			messages = append(messages, dm)
		}
		want, err := core.MessagesDigest(messages)
		if err != nil {
			t.Fatalf("MessagesDigest: %v", err)
		}
		if got := requests[i].Messages; got != want {
			t.Errorf("message %d messages = %q, want %q", i, got, want)
		}
		if requests[i].Outputs == "" {
			t.Errorf("message %d has no outputs digest for its mandatory output grant", i)
		}
	}
}

// TestChatAlwaysSendsOutputGrant proves an app send without an output grant
// cannot be produced by the chat, including when its Config leaves no opt-in.
func TestChatAlwaysSendsOutputGrant(t *testing.T) {
	t.Chdir(t.TempDir())
	issuer := &fakeIssuer{grant: &chatGrantResponse{
		URL:       "https://s3.example/app-artifacts",
		Fields:    map[string]string{"key": "dev/s-test/grant/${filename}", "policy": "policy"},
		MaxBytes:  1 << 20,
		Expires:   time.Now().Add(time.Hour).UTC().Truncate(time.Second),
		Recipient: "age1testrecipient",
		Identity:  "AGE-SECRET-KEY-TEST",
	}}
	threads := &fakeThreads{}
	cl := newClients(t, threads, &fakeRuns{events: runEvents()})
	cfg := testConfig("http://api.test")
	cfg.Issuer = issuer.start(t)

	var out strings.Builder
	if err := chat.Run(context.Background(), cfg,
		strings.NewReader("hi\nagain\n/quit\n"), &out, cl); err != nil {
		t.Fatalf("chat.Run: %v", err)
	}
	for i, req := range threads.sendRequests() {
		if req.GetOutputGrant() == nil {
			t.Errorf("send %d carries no output grant", i)
		}
	}
	if got := len(threads.sendRequests()); got != 2 {
		t.Fatalf("SendMessage calls = %d, want 2", got)
	}
}

// TestChatSignsOutputsDigest proves the CLI sends the dev grant as the ordered
// threads.v1 output grant and signs the outputs digest of exactly that grant in
// the message token.
func TestChatSignsOutputsDigest(t *testing.T) {
	t.Chdir(t.TempDir())
	expires := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	fields := map[string]string{
		"key":             "dev/th1/run1/${filename}",
		"policy":          "policy-value",
		"x-amz-signature": "signature-value",
	}
	issuer := &fakeIssuer{grant: &chatGrantResponse{
		URL:       "https://s3.example/app-artifacts",
		Fields:    fields,
		MaxBytes:  1 << 20,
		Expires:   expires,
		Recipient: "age1qyqszqgpqyqs",
		Identity:  "AGE-SECRET-KEY-1",
	}}
	threads := &fakeThreads{}
	cl := newClients(t, threads, &fakeRuns{events: runEvents()})
	cfg := testConfig("http://api.test")
	cfg.Issuer = issuer.start(t)

	var out strings.Builder
	if err := chat.Run(context.Background(), cfg,
		strings.NewReader("hi\n/quit\n"), &out, cl); err != nil {
		t.Fatalf("chat.Run: %v", err)
	}
	got, _ := threads.snapshot()
	if got == nil {
		t.Fatal("SendMessage was not called")
	}
	wireGrant := got.GetOutputGrant()
	if wireGrant == nil {
		t.Fatal("the request carries no output grant")
	}
	if wireGrant.GetUrl() != "https://s3.example/app-artifacts" ||
		wireGrant.GetMaxBytes() != 1<<20 ||
		wireGrant.GetRecipient() != "age1qyqszqgpqyqs" ||
		!wireGrant.GetExpires().AsTime().Equal(expires) {
		t.Errorf("request grant = %+v, want the issuer's grant with whole-second expiry", wireGrant)
	}
	var names []string
	orderedFields := make([]core.FormField, 0, len(wireGrant.GetFields()))
	for _, f := range wireGrant.GetFields() {
		names = append(names, f.GetName())
		orderedFields = append(orderedFields, core.FormField{Name: f.GetName(), Value: f.GetValue()})
	}
	if !slices.Equal(names, []string{"key", "policy", "x-amz-signature"}) {
		t.Errorf("request grant fields = %v, want sorted names", names)
	}
	wantOutputs, err := core.OutputsDigest(core.OutputGrant{
		URL:         wireGrant.GetUrl(),
		Fields:      orderedFields,
		MaxBytes:    wireGrant.GetMaxBytes(),
		ExpiresUnix: wireGrant.GetExpires().AsTime().Unix(),
		Recipient:   wireGrant.GetRecipient(),
	})
	if err != nil {
		t.Fatalf("OutputsDigest: %v", err)
	}
	requests := issuer.requested()
	if len(requests) != 1 {
		t.Fatalf("message token requests = %d, want 1", len(requests))
	}
	if requests[0].Outputs != wantOutputs {
		t.Errorf("token outputs = %q, want %q", requests[0].Outputs, wantOutputs)
	}
	if requests[0].Messages == "" {
		t.Error("token messages digest is empty")
	}
}

// TestChatWritesNothingSecret proves the token never reaches the terminal: a
// user running chat sees the conversation, not their credential.
func TestChatWritesNothingSecret(t *testing.T) {
	threads := &fakeThreads{}
	testIssuer := &fakeIssuer{}
	cl := newClients(t, threads, &fakeRuns{events: runEvents()})

	cfg := testConfig("http://api.test")
	cfg.Issuer = testIssuer.start(t)

	var out strings.Builder
	if err := chat.Run(context.Background(), cfg,
		strings.NewReader("hi\n/quit\n"), &out, cl); err != nil {
		t.Fatalf("chat.Run: %v", err)
	}
	if strings.Contains(out.String(), "token-1") {
		t.Errorf("the terminal output contains the message token:\n%s", out.String())
	}
}

// newClients mounts the public services and App's thread service behind one
// httptest server.
// directClients are clients for base with no fake behind them.
func directClients(base string) chat.Clients {
	return sdkClients(http.DefaultClient, base)
}

// sdkClients are the clients cmd/artctl builds: the Go SDK client.
func sdkClients(hc *http.Client, base string) chat.Clients {
	app, err := client.New(base, client.WithHTTPClient(hc))
	if err != nil {
		// chat.Run refuses clients without an App, so the test fails there.
		return chat.Clients{}
	}
	return chat.Clients{App: app}
}

func newClients(
	t *testing.T,
	threads *fakeThreads,
	runs *fakeRuns,
) chat.Clients {
	t.Helper()
	// A saved conversation must never land in the developer's own state
	// directory, and one test's history must not leak into another's. A test
	// that inspects the path sets its own after this call.
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	mux := http.NewServeMux()
	threadPath, threadHandler := v1connect.NewThreadServiceHandler(threads)
	mux.Handle(threadPath, threadHandler)
	runPath, runHandler := v1connect.NewRunServiceHandler(runs)
	mux.Handle(runPath, runHandler)
	appPath, appHandler := threadsv1connect.NewThreadServiceHandler(&fakeAppThreads{threads})
	mux.Handle(appPath, appHandler)
	controlPath, controlHandler := v1connect.NewControlServiceHandler(&fakeControl{runs: runs})
	mux.Handle(controlPath, controlHandler)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	issuerLog.reset()
	return sdkClients(srv.Client(), srv.URL)
}

// runEvents is one finished run with a single text message.
func runEvents() []*v1.RunEvent {
	ts := timestamppb.New(time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC))
	return []*v1.RunEvent{
		{Type: "STEP_STARTED", StepId: "m1", Attempt: "a1", Ts: ts},
		{Type: "TEXT_MESSAGE_START", StepId: "m1", Attempt: "a1", Ts: ts},
		{Type: "TEXT_MESSAGE_CONTENT", StepId: "m1", Attempt: "a1", PayloadJson: `{"delta":"hello"}`, Ts: ts},
		{Type: "TEXT_MESSAGE_END", StepId: "m1", Attempt: "a1", Ts: ts},
		{
			Type:        "RUN_FINISHED",
			PayloadJson: `{"final":"hello","new_messages":[{"id":"a1","role":"assistant","content":"hello"}]}`,
			Ts:          timestamppb.New(ts.AsTime().Add(time.Second)),
		},
	}
}

// testConfig is the dev identity every test uses. The issuer is the one
// TestMain starts, so no test needs a live dev stack.
func testConfig(api string) chat.Config {
	return chat.Config{
		API:    api,
		Issuer: testIssuerURL,
		Tenant: "dev",
		User:   "dev",
		Space:  "space1",
		Thread: "s-test",
	}
}

func TestChatSendsAttachmentsAndRendersRun(t *testing.T) {
	t.Chdir(t.TempDir())
	const csv = "region,amount\nnorth,1\n"
	if err := os.WriteFile("f.csv", []byte(csv), 0o600); err != nil {
		t.Fatalf("write attachment: %v", err)
	}

	threads := &fakeThreads{}
	runs := &fakeRuns{events: runEvents()}
	cl := newClients(t, threads, runs)

	var out strings.Builder
	err := chat.Run(
		context.Background(),
		testConfig("http://api.test"),
		strings.NewReader("/attach f.csv\nhi\n/quit\n"),
		&out,
		cl,
	)
	if err != nil {
		t.Fatalf("chat.Run: %v", err)
	}

	got, auth := threads.snapshot()
	if got == nil {
		t.Fatal("SendMessage was not called")
	}
	if want := "Bearer test-token"; auth != want {
		t.Errorf("authorization = %q, want %q", auth, want)
	}
	if msgs := got.GetMessages(); len(msgs) != 1 || msgs[0].GetContent() != "hi" {
		t.Errorf("messages = %+v, want one user message %q", msgs, "hi")
	}
	if len(got.GetInputFiles()) != 1 {
		t.Fatalf("input files = %d, want 1: the app path carries /attach as a link", len(got.GetInputFiles()))
	}
	if name := got.GetInputFiles()[0].GetName(); name != "f.csv" {
		t.Errorf("input file name = %q, want %q", name, "f.csv")
	}
	sum := sha256.Sum256([]byte(csv))
	if gotSha := got.GetInputFiles()[0].GetSha256(); gotSha != hex.EncodeToString(sum[:]) {
		t.Errorf("input file sha256 = %q, want the content's sha256", gotSha)
	}

	for _, want := range []string{"agent> ", "done ·"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
}

// TestHistorySentAndAppended proves the CLI is the conversation's owner: each
// turn sends everything so far, and the assistant message from RUN_FINISHED is
// appended before the next turn.
func TestHistorySentAndAppended(t *testing.T) {
	t.Chdir(t.TempDir())
	threads := &fakeThreads{}
	runs := &fakeRuns{events: runEvents()}
	cl := newClients(t, threads, runs)

	var out strings.Builder
	if err := chat.Run(context.Background(), testConfig("http://api.test"),
		strings.NewReader("hi\nagain\n/quit\n"), &out, cl); err != nil {
		t.Fatalf("chat.Run: %v", err)
	}

	reqs := threads.sendRequests()
	if len(reqs) != 2 {
		t.Fatalf("SendMessage calls = %d, want 2", len(reqs))
	}
	first := reqs[0].GetMessages()
	if len(first) != 1 || first[0].GetRole() != "user" || first[0].GetContent() != "hi" {
		t.Errorf("first turn messages = %+v, want the user message hi", first)
	}
	second := reqs[1].GetMessages()
	if len(second) != 3 {
		t.Fatalf("second turn messages = %d, want user, assistant, user: %+v", len(second), second)
	}
	want := []struct{ role, content string }{
		{"user", "hi"},
		{"assistant", "hello"},
		{"user", "again"},
	}
	for i, w := range want {
		if second[i].GetRole() != w.role || second[i].GetContent() != w.content {
			t.Errorf("second turn message %d = %s %q, want %s %q",
				i, second[i].GetRole(), second[i].GetContent(), w.role, w.content)
		}
	}
}

// TestThreadFilePermissions proves a saved conversation is private: its
// directory is 0700 and its file 0600.
func TestThreadFilePermissions(t *testing.T) {
	threads := &fakeThreads{}
	cl := newClients(t, threads, &fakeRuns{events: runEvents()})
	stateDir := t.TempDir()
	t.Setenv("XDG_STATE_HOME", stateDir)
	t.Chdir(t.TempDir())

	var out strings.Builder
	if err := chat.Run(context.Background(), testConfig("http://api.test"),
		strings.NewReader("hi\n/quit\n"), &out, cl); err != nil {
		t.Fatalf("chat.Run: %v", err)
	}

	dir := filepath.Join(stateDir, "artctl", "dev")
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat thread directory: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o700 {
		t.Errorf("thread directory mode = %04o, want 0700", got)
	}

	file := filepath.Join(dir, "s-test.json")
	info, err = os.Stat(file)
	if err != nil {
		t.Fatalf("stat thread file: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Errorf("thread file mode = %04o, want 0600", got)
	}
}

func TestChatRunInProgressMessage(t *testing.T) {
	threads := &fakeThreads{
		err: connect.NewError(connect.CodeFailedPrecondition, errors.New("run in progress")),
	}
	cl := newClients(t, threads, &fakeRuns{})

	var out strings.Builder
	if err := chat.Run(context.Background(), testConfig("http://api.test"),
		strings.NewReader("hi\n/quit\n"), &out, cl); err != nil {
		t.Fatalf("chat.Run: %v", err)
	}

	const want = "a run is still in progress in this thread — wait or /new"
	if !strings.Contains(out.String(), want) {
		t.Errorf("output lacks %q:\n%s", want, out.String())
	}
}

// threadIDRe finds "thread <id>" lines, including "new thread <id>".
var threadIDRe = regexp.MustCompile(`thread (s-[0-9a-z]+)`)

func TestChatNewThreadChangesID(t *testing.T) {
	threads := &fakeThreads{}
	cl := newClients(t, threads, &fakeRuns{})

	var out strings.Builder
	if err := chat.Run(context.Background(), testConfig("http://api.test"),
		strings.NewReader("/thread\n/new\n/thread\n"), &out, cl); err != nil {
		t.Fatalf("chat.Run: %v", err)
	}

	ids := threadIDRe.FindAllStringSubmatch(out.String(), -1)
	if len(ids) < 2 {
		t.Fatalf("output names fewer than two threads:\n%s", out.String())
	}
	first, last := ids[0][1], ids[len(ids)-1][1]
	if first == last {
		t.Errorf("thread id did not change: %q", first)
	}
	if got := threads.created(); len(got) != 1 || got[0] != "test-settings" {
		t.Errorf("CreateThread settings = %v, want one document for the new thread", got)
	}
}

func TestChatUnreachableAPI(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	// A server that is already closed is a port nothing listens on.
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	url := srv.URL
	srv.Close()

	var out strings.Builder
	err := chat.Run(context.Background(), testConfig(url),
		strings.NewReader("hi\n/quit\n"), &out,
		directClients(url),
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

	threads := &fakeThreads{}
	runs := &fakeRuns{events: runEvents(), cancel: cancel}
	cl := newClients(t, threads, runs)

	var out strings.Builder
	done := make(chan error, 1)
	go func() {
		done <- chat.Run(ctx, testConfig("http://api.test"),
			strings.NewReader("hi\n/quit\n"), &out, cl)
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
	threads := &fakeThreads{runID: "not a run id"}
	cl := newClients(t, threads, &fakeRuns{})

	var out strings.Builder
	if err := chat.Run(context.Background(), testConfig("http://api.test"),
		strings.NewReader("hi\n/quit\n"), &out, cl); err != nil {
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
	threads := &fakeThreads{
		models:       []string{"test-model", "glm"},
		defaultModel: "test-model",
	}
	cl := newClients(t, threads, &fakeRuns{events: runEvents()})

	var out strings.Builder
	err := chat.Run(context.Background(), testConfig("http://api.test"),
		strings.NewReader("/models\n/model not-a-model\n/model glm\nhi\n/quit\n"), &out, cl)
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

	got, _ := threads.snapshot()
	if got == nil {
		t.Fatal("SendMessage was not called")
	}
	// The app path takes its model from the signed thread settings, so the
	// request carries no model field.
	if _, ok := reflect.TypeOf(got).Elem().FieldByName("Model"); ok {
		t.Error("the threads.v1 SendMessageRequest type carries a model field")
	}
}

// TestCancelCommandCallsCancelRun cancels the run whose watch ended without a
// terminal event, which is the run /cancel is for.
func TestCancelCommandCallsCancelRun(t *testing.T) {
	threads := &fakeThreads{}
	runs := &fakeRuns{events: []*v1.RunEvent{
		{Type: "TEXT_MESSAGE_CONTENT", PayloadJson: `{"delta":"hi"}`},
	}}
	cl := newClients(t, threads, runs)

	var out strings.Builder
	if err := chat.Run(context.Background(), testConfig("http://api.test"),
		strings.NewReader("hi\n/cancel\n/quit\n"), &out, cl); err != nil {
		t.Fatalf("chat.Run: %v", err)
	}

	requireCancelRun(t, runs)
	if !strings.Contains(out.String(), "cancel requested for run r1") {
		t.Errorf("output lacks the cancel acknowledgement:\n%s", out.String())
	}
}

// TestChatInterruptOffersCancel proves Ctrl+C offers to cancel the running run
// and that answering yes sends CancelRun for it.
func TestChatInterruptOffersCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	threads := &fakeThreads{}
	runs := &fakeRuns{
		events: []*v1.RunEvent{{Type: "TEXT_MESSAGE_CONTENT", PayloadJson: `{"delta":"hi"}`}},
		cancel: cancel,
	}
	cl := newClients(t, threads, runs)

	var out strings.Builder
	done := make(chan error, 1)
	go func() {
		done <- chat.Run(ctx, testConfig("http://api.test"),
			strings.NewReader("hi\ny\n/quit\n"), &out, cl)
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
	requireCancelRun(t, runs)
}

// requireCancelRun proves the run was cancelled through the app path: one
// ApplyAppControl with the issuer's signed cancel_run for the run's thread and
// mjti, and no legacy CancelRun or run token.
func requireCancelRun(t *testing.T, runs *fakeRuns) {
	t.Helper()
	if got := runs.cancelledRuns(); len(got) != 0 {
		t.Errorf("legacy CancelRun calls = %v, want none", got)
	}
	if got, want := runs.controlCommands(), []string{"control-token"}; !slices.Equal(got, want) {
		t.Fatalf("ApplyAppControl commands = %v, want %v", got, want)
	}
	asked := issuerLog.at("/control")
	if len(asked) != 1 {
		t.Fatalf("control requests = %d, want 1", len(asked))
	}
	want := map[string]any{"tenant": "dev", "action": "cancel_run", "thread": "s-test", "mjti": "mjti-test"}
	if !reflect.DeepEqual(asked[0], want) {
		t.Errorf("control request = %v, want %v", asked[0], want)
	}
	if n := len(issuerLog.at("/token")); n != 0 {
		t.Errorf("run-token requests = %d, want 0", n)
	}
}

// exportStore is the dev app's storage with a dev issuer in front of it, for
// the /get tests: POST /grant answers with a real age identity, the run's
// events report each export, and POST /export presigns a link to the stored
// ciphertext. It records which keys were asked for.
type exportStore struct {
	mu       sync.Mutex
	objects  map[string][]byte
	asked    []string
	identity *age.X25519Identity
}

// newExportStore stores each named plaintext as age ciphertext under a grant
// key for thread s-test and returns the issuer URL and the events of a run
// that reports those exports.
func newExportStore(t *testing.T, files map[string][]byte) (*exportStore, string, []*v1.RunEvent) {
	t.Helper()
	identity, err := age.GenerateX25519Identity() //nolint:staticcheck // X25519 is the grant recipient format the dev issuer mints (§13a).
	if err != nil {
		t.Fatalf("GenerateX25519Identity: %v", err)
	}
	f := &exportStore{objects: map[string][]byte{}, identity: identity}
	var artifacts []map[string]any
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		var ct strings.Builder
		w, err := age.Encrypt(&ct, identity.Recipient())
		if err != nil {
			t.Fatalf("age.Encrypt: %v", err)
		}
		_, _ = w.Write(files[name])
		if err := w.Close(); err != nil {
			t.Fatalf("age close: %v", err)
		}
		key := "dev/s-test/0123456789abcdef/" + name
		f.objects[key] = []byte(ct.String())
		sum := sha256.Sum256(files[name])
		artifacts = append(artifacts, map[string]any{
			"name": name, "key": key, "size": len(files[name]), "sha256": hex.EncodeToString(sum[:]),
		})
	}
	storage := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key, _ := url.PathUnescape(strings.TrimPrefix(r.URL.Path, "/obj/"))
		f.mu.Lock()
		body, ok := f.objects[key]
		f.mu.Unlock()
		if r.Method != http.MethodGet || !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(storage.Close)
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/settings":
			_, _ = io.WriteString(w, `{"settings":"test-settings","settings_version":1}`)
		case "/message":
			_, _ = io.WriteString(w, `{"token":"test-token","jti":"mjti-test","expires_in":900}`)
		case "/watch":
			_, _ = io.WriteString(w, `{"token":"watch-token","jti":"wjti","expires_in":60}`)
		case "/grant":
			_ = json.NewEncoder(w).Encode(chatGrantResponse{
				URL:       storage.URL + "/app-artifacts",
				Fields:    map[string]string{"key": "dev/s-test/0123456789abcdef/${filename}", "policy": "p"},
				MaxBytes:  1 << 20,
				Expires:   time.Now().Add(time.Hour).UTC().Truncate(time.Second),
				Recipient: identity.Recipient().String(),
				Identity:  identity.String(),
			})
		case "/export":
			var req struct{ Thread, Key string }
			if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			f.mu.Lock()
			f.asked = append(f.asked, req.Thread+" "+req.Key)
			f.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]string{"url": storage.URL + "/obj/" + url.PathEscape(req.Key)})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(issuer.Close)
	payload, err := json.Marshal(map[string]any{"final": "exported", "artifacts": artifacts, "new_messages": []any{}})
	if err != nil {
		t.Fatalf("marshal RUN_FINISHED: %v", err)
	}
	ts := timestamppb.New(time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC))
	return f, issuer.URL, []*v1.RunEvent{{Type: "RUN_FINISHED", PayloadJson: string(payload), Ts: ts}}
}

// exportConfig is testConfig with the export test's issuer.
func exportConfig(issuer string) chat.Config {
	cfg := testConfig("http://api.test")
	cfg.Issuer = issuer
	return cfg
}

// TestGetListsRecordedExports proves bare /get lists the last run's exports,
// and /get <run> lists a remembered run, using both event forms that report
// artifacts without duplicating an export reported by both.
func TestGetListsRecordedExports(t *testing.T) {
	t.Chdir(t.TempDir())
	const (
		runID   = "0123456789abcdef0123456789abcdef"
		artwork = `"name":"a.txt","key":"dev/s-test/grant/a.txt","size":3,"sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"`
	)
	events := []*v1.RunEvent{
		{Type: "CUSTOM", PayloadJson: `{"name":"artifact.exported","artifacts":[{` + artwork + `}]}`},
		{Type: "RUN_FINISHED", PayloadJson: `{"final":"exported","artifacts":[{` + artwork + `}],"new_messages":[]}`},
	}
	threads := &fakeThreads{runID: runID}
	cl := newClients(t, threads, &fakeRuns{events: events})
	var out strings.Builder
	in := "export it\n/get\n/get " + runID + "\n/quit\n"
	if err := chat.Run(context.Background(), testConfig("http://api.test"),
		strings.NewReader(in), &out, cl); err != nil {
		t.Fatalf("chat.Run: %v", err)
	}
	text := out.String()
	if got := strings.Count(text, "exports for run "+runID); got != 2 {
		t.Fatalf("run export headings = %d, want one for each listing:\n%s", got, text)
	}
	for _, want := range []string{"a.txt", "3 B", "sha256:ba7816bf8f01"} {
		if got := strings.Count(text, want); got != 2 {
			t.Errorf("listings contain %q %d times, want 2:\n%s", want, got, text)
		}
	}
}

// TestGetWritesFileAndRefusesOverwrite proves /get saves an export the run
// delivered through its grant, decrypted, under its base name as the local
// name, and refuses to replace an existing file unless /get! is used.
func TestGetWritesFileAndRefusesOverwrite(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.WriteFile("a.txt", []byte("old"), 0o600); err != nil {
		t.Fatalf("seed local file: %v", err)
	}
	store, issuer, events := newExportStore(t, map[string][]byte{"a.txt": []byte("new")})
	cl := newClients(t, &fakeThreads{}, &fakeRuns{events: events})

	var out strings.Builder
	if err := chat.Run(context.Background(), exportConfig(issuer),
		strings.NewReader("export it\n/get out/a.txt\n/get! out/a.txt\n/quit\n"), &out, cl); err != nil {
		t.Fatalf("chat.Run: %v", err)
	}
	if !strings.Contains(out.String(), "exists; use /get!") {
		t.Errorf("output does not refuse the overwrite:\n%s", out.String())
	}
	if got, err := os.ReadFile("a.txt"); err != nil || string(got) != "new" {
		t.Fatalf("local file = %q (err %v), want the downloaded content", got, err)
	}
	if !strings.Contains(out.String(), "saved ./a.txt (3 B)") {
		t.Errorf("output does not report the saved file:\n%s", out.String())
	}
	store.mu.Lock()
	asked := slices.Clone(store.asked)
	store.mu.Unlock()
	if want := "s-test dev/s-test/0123456789abcdef/a.txt"; len(asked) != 1 || asked[0] != want {
		t.Errorf("export links asked = %q, want one for %q (the refused /get fetches nothing)", asked, want)
	}
	if strings.Contains(out.String(), store.identity.String()) || strings.Contains(out.String(), "/obj/") {
		t.Errorf("the output carries the identity or the export link:\n%s", out.String())
	}
	if n := len(issuerLog.at("/token")); n != 0 {
		t.Errorf("/get asked for %d legacy run tokens, want none", n)
	}
}

// TestGetQuotedNameWithSpaces proves quoted names with spaces reach the
// export and the local path, and an unterminated quote is refused.
func TestGetQuotedNameWithSpaces(t *testing.T) {
	t.Chdir(t.TempDir())
	_, issuer, events := newExportStore(t, map[string][]byte{"04 - Deck vF7.pdf": []byte("pdf")})
	cl := newClients(t, &fakeThreads{}, &fakeRuns{events: events})
	var out strings.Builder
	in := "export it\n/get \"04 - Deck vF7.pdf\"\n/get '04 - Deck vF7.pdf' 'my copy.pdf'\n/get \"unterminated\n/quit\n"
	if err := chat.Run(context.Background(), exportConfig(issuer),
		strings.NewReader(in), &out, cl); err != nil {
		t.Fatalf("chat.Run: %v", err)
	}
	for _, name := range []string{"04 - Deck vF7.pdf", "my copy.pdf"} {
		if got, err := os.ReadFile(name); err != nil /* #nosec G304 -- fixed test names */ || string(got) != "pdf" {
			t.Errorf("%s = %q (err %v), want the export", name, got, err)
		}
	}
	if !strings.Contains(out.String(), "usage: /get") {
		t.Errorf("an unterminated quote is not refused:\n%s", out.String())
	}
}

// TestGetRefusesTamperedExport proves /get saves nothing when the stored
// export does not decrypt to the sha256 the run reported.
func TestGetRefusesTamperedExport(t *testing.T) {
	t.Chdir(t.TempDir())
	store, issuer, events := newExportStore(t, map[string][]byte{"a.txt": []byte("new")})
	other, _, _ := newExportStore(t, map[string][]byte{"a.txt": []byte("bad")})
	store.mu.Lock()
	// Same key, ciphertext of other bytes to the wrong key: the decryption
	// fails. Then right key, wrong bytes: the digest check fails.
	store.objects["dev/s-test/0123456789abcdef/a.txt"] = other.objects["dev/s-test/0123456789abcdef/a.txt"]
	store.mu.Unlock()
	cl := newClients(t, &fakeThreads{}, &fakeRuns{events: events})
	var out strings.Builder
	if err := chat.Run(context.Background(), exportConfig(issuer),
		strings.NewReader("export it\n/get a.txt\n/quit\n"), &out, cl); err != nil {
		t.Fatalf("chat.Run: %v", err)
	}
	if !strings.Contains(out.String(), "cannot be decrypted") {
		t.Errorf("a foreign ciphertext was not refused:\n%s", out.String())
	}
	if _, err := os.Stat("a.txt"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a.txt exists after a refused download (err %v)", err)
	}

	var ct strings.Builder
	w, err := age.Encrypt(&ct, store.identity.Recipient())
	if err != nil {
		t.Fatalf("age.Encrypt: %v", err)
	}
	_, _ = w.Write([]byte("bad"))
	_ = w.Close()
	store.mu.Lock()
	store.objects["dev/s-test/0123456789abcdef/a.txt"] = []byte(ct.String())
	store.mu.Unlock()
	out.Reset()
	if err := chat.Run(context.Background(), exportConfig(issuer),
		strings.NewReader("export it\n/get a.txt\n/quit\n"), &out, newClients(t, &fakeThreads{}, &fakeRuns{events: events})); err != nil {
		t.Fatalf("chat.Run: %v", err)
	}
	if !strings.Contains(out.String(), "does not match the size and sha256") {
		t.Errorf("an export with other bytes was not refused:\n%s", out.String())
	}
	if _, err := os.Stat("a.txt"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a.txt exists after a refused download (err %v)", err)
	}
}

// TestGetWithoutRememberedExportExplains proves /get names the session as its
// boundary when a run reported no matching export.
func TestGetWithoutRememberedExportExplains(t *testing.T) {
	t.Chdir(t.TempDir())
	cl := newClients(t, &fakeThreads{}, &fakeRuns{events: runEvents()})
	var out strings.Builder
	if err := chat.Run(context.Background(), testConfig("http://api.test"),
		strings.NewReader("hi\n/get a.txt\n/quit\n"), &out, cl); err != nil {
		t.Fatalf("chat.Run: %v", err)
	}
	if !strings.Contains(out.String(), `no export named "a.txt" in this session`) {
		t.Errorf("/get without a remembered export does not explain:\n%s", out.String())
	}
}

// TestEndCommand ends the current thread and says the files are kept.
func TestEndCommand(t *testing.T) {
	threads := &fakeThreads{}
	runs := &fakeRuns{}
	cl := newClients(t, threads, runs)
	var out strings.Builder
	if err := chat.Run(context.Background(), testConfig("http://api.test"),
		strings.NewReader("/end\n/quit\n"), &out, cl); err != nil {
		t.Fatalf("chat.Run: %v", err)
	}
	if got := threads.endedThreads(); len(got) != 0 {
		t.Errorf("legacy EndThread calls = %v, want none", got)
	}
	if got, want := runs.controlCommands(), []string{"control-token"}; !slices.Equal(got, want) {
		t.Fatalf("ApplyAppControl commands = %v, want %v", got, want)
	}
	want := []map[string]any{{"tenant": "dev", "action": "end_thread", "thread": "s-test"}}
	if got := issuerLog.at("/control"); !reflect.DeepEqual(got, want) {
		t.Errorf("control requests = %v, want %v", got, want)
	}
	if !strings.Contains(out.String(), "thread ended") {
		t.Errorf("output lacks the end acknowledgement:\n%s", out.String())
	}
}

// actionHash is the README §9.1 hash the runtime puts in approval.requested.
// A fixture it cannot hash gets a hash no action has, so the test that uses it
// fails on the refused approval instead of passing on a wrong one.
func actionHash(tool, args string) string {
	hash, err := core.ActionHash(tool, json.RawMessage(args))
	if err != nil {
		return "sha256:" + strings.Repeat("0", 64)
	}
	return hash
}

// approvalRequest is one run that asks to write a note and then finishes.
func approvalRequest() []*v1.RunEvent {
	ts := timestamppb.New(time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC))
	return []*v1.RunEvent{
		{Type: "TOOL_CALL_START", StepId: "t1-0", PayloadJson: `{"tool_call_id":"c1","name":"mcp_notes_create"}`, Ts: ts},
		{
			Type: "CUSTOM", StepId: "t1-0", Ts: ts,
			PayloadJson: `{"name":"approval.requested","approval_id":"aw-1","tool":"mcp_notes_create","arguments":{"title":"test"},"action_hash":"` + actionHash("mcp_notes_create", `{"title":"test"}`) + `","timeout_sec":600}`,
		},
		{Type: "RUN_FINISHED", PayloadJson: `{"final":"done"}`, Ts: timestamppb.New(ts.AsTime().Add(time.Second))},
	}
}

// TestApprovalPromptYes proves the CLI prints the approval question and sends
// the user's yes to the run while it is still watching.
func TestApprovalPromptYes(t *testing.T) {
	threads := &fakeThreads{}
	runs := &fakeRuns{events: approvalRequest()}
	cl := newClients(t, threads, runs)

	var out strings.Builder
	if err := chat.Run(context.Background(), testConfig("http://api.test"),
		strings.NewReader("hi\ny\n/quit\n"), &out, cl); err != nil {
		t.Fatalf("chat.Run: %v", err)
	}

	const want = `? approve mcp_notes_create {"title":"test"}  [y/N] `
	if !strings.Contains(out.String(), want) {
		t.Errorf("output lacks %q:\n%s", want, out.String())
	}
	if got, want := runs.answers(), []approvalAnswer{{runID: "r1", approvalID: "aw-1", approved: true}}; !slices.Equal(got, want) {
		t.Errorf("Approve calls = %+v, want %+v", got, want)
	}
}

// TestApprovalPromptDefaultNo proves anything that is not yes denies the
// action, so pressing enter never approves a write.
func TestApprovalPromptDefaultNo(t *testing.T) {
	threads := &fakeThreads{}
	runs := &fakeRuns{events: approvalRequest()}
	cl := newClients(t, threads, runs)

	var out strings.Builder
	if err := chat.Run(context.Background(), testConfig("http://api.test"),
		strings.NewReader("hi\n\n/quit\n"), &out, cl); err != nil {
		t.Fatalf("chat.Run: %v", err)
	}
	if !strings.Contains(out.String(), "[y/N]") {
		t.Errorf("output lacks the approval prompt:\n%s", out.String())
	}
	if got, want := runs.answers(), []approvalAnswer{{runID: "r1", approvalID: "aw-1", approved: false}}; !slices.Equal(got, want) {
		t.Errorf("Approve calls = %+v, want %+v", got, want)
	}
}

// TestApprovalAutoApprove proves --yes answers the question without reading
// stdin, so a scripted run cannot block on a prompt.
func TestApprovalAutoApprove(t *testing.T) {
	threads := &fakeThreads{}
	runs := &fakeRuns{events: approvalRequest()}
	cl := newClients(t, threads, runs)

	cfg := testConfig("http://api.test")
	cfg.Yes = true

	var out strings.Builder
	if err := chat.Run(context.Background(), cfg,
		strings.NewReader("hi\n/quit\n"), &out, cl); err != nil {
		t.Fatalf("chat.Run: %v", err)
	}
	if !strings.Contains(out.String(), "(auto-approved)") {
		t.Errorf("output lacks the auto-approval marker:\n%s", out.String())
	}
	if got, want := runs.answers(), []approvalAnswer{{runID: "r1", approvalID: "aw-1", approved: true}}; !slices.Equal(got, want) {
		t.Errorf("Approve calls = %+v, want %+v", got, want)
	}
}

// destructiveApprovalRequest is one run that asks to delete a note and then
// finishes. The runtime computed the phrase; the model never supplies it.
func destructiveApprovalRequest() []*v1.RunEvent {
	ts := timestamppb.New(time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC))
	return []*v1.RunEvent{
		{Type: "TOOL_CALL_START", StepId: "t1-0", PayloadJson: `{"tool_call_id":"c1","name":"mcp_notes_delete"}`, Ts: ts},
		{
			Type: "CUSTOM", StepId: "t1-0", Ts: ts,
			PayloadJson: `{"name":"approval.requested","approval_id":"aw-2","tool":"mcp_notes_delete","level":"double","phrase":"delete 7","arguments":{"id":"7"},"args":{"id":"7"},"args_sha256":"abc","action_hash":"` + actionHash("mcp_notes_delete", `{"id":"7"}`) + `","timeout_sec":600}`,
		},
		{Type: "RUN_FINISHED", PayloadJson: `{"final":"done"}`, Ts: timestamppb.New(ts.AsTime().Add(time.Second))},
	}
}

// TestApprovalDestructivePhrase proves a destructive action asks for the
// runtime's phrase after the yes, and sends it with the approval.
func TestApprovalDestructivePhrase(t *testing.T) {
	threads := &fakeThreads{}
	runs := &fakeRuns{events: destructiveApprovalRequest()}
	cl := newClients(t, threads, runs)

	var out strings.Builder
	if err := chat.Run(context.Background(), testConfig("http://api.test"),
		strings.NewReader("hi\ny\ndelete 7\n/quit\n"), &out, cl); err != nil {
		t.Fatalf("chat.Run: %v", err)
	}
	const want = "Type  delete 7  to confirm:"
	if !strings.Contains(out.String(), want) {
		t.Errorf("output lacks %q:\n%s", want, out.String())
	}
	wantCalls := []approvalAnswer{{runID: "r1", approvalID: "aw-2", approved: true, confirmation: "delete 7"}}
	if got := runs.answers(); !slices.Equal(got, wantCalls) {
		t.Errorf("Approve calls = %+v, want %+v", got, wantCalls)
	}
}

// TestApprovalDestructiveRetriesPhrase proves a wrong phrase is reported by
// the gateway, prompted again, and the approval only proceeds on a match.
func TestApprovalDestructiveRetriesPhrase(t *testing.T) {
	threads := &fakeThreads{}
	runs := &fakeRuns{events: destructiveApprovalRequest(), requireConfirmation: "delete 7"}
	cl := newClients(t, threads, runs)

	var out strings.Builder
	if err := chat.Run(context.Background(), testConfig("http://api.test"),
		strings.NewReader("hi\ny\ndelete 6\ndelete 7\n/quit\n"), &out, cl); err != nil {
		t.Fatalf("chat.Run: %v", err)
	}
	if !strings.Contains(out.String(), "confirmation does not match") {
		t.Errorf("output lacks the mismatch report:\n%s", out.String())
	}
	want := []approvalAnswer{
		{runID: "r1", approvalID: "aw-2", approved: true, confirmation: "delete 6"},
		{runID: "r1", approvalID: "aw-2", approved: true, confirmation: "delete 7"},
	}
	if got := runs.answers(); !slices.Equal(got, want) {
		t.Errorf("Approve calls = %+v, want %+v", got, want)
	}
}

// TestYesDoesNotConfirmDestructive proves --yes alone does not approve a
// destructive action: the scripted path must opt in with --yes-destructive.
func TestYesDoesNotConfirmDestructive(t *testing.T) {
	threads := &fakeThreads{}
	runs := &fakeRuns{events: destructiveApprovalRequest()}
	cl := newClients(t, threads, runs)

	cfg := testConfig("http://api.test")
	cfg.Yes = true

	var out strings.Builder
	if err := chat.Run(context.Background(), cfg,
		strings.NewReader("hi\n/quit\n"), &out, cl); err != nil {
		t.Fatalf("chat.Run: %v", err)
	}
	if strings.Contains(out.String(), "(auto-approved)") {
		t.Errorf("--yes auto-approved a destructive action:\n%s", out.String())
	}
	want := []approvalAnswer{{runID: "r1", approvalID: "aw-2", approved: false}}
	if got := runs.answers(); !slices.Equal(got, want) {
		t.Errorf("Approve calls = %+v, want %+v", got, want)
	}
}

// TestChatRejectsInvalidThreadID verifies the CLI validates a thread before
// building a request.
func TestChatRejectsInvalidThreadID(t *testing.T) {
	// Every ID the CLI sends reaches a Restate key, so it is validated here
	// before the request is built.
	cfg := testConfig("http://api.test")
	cfg.Thread = "not a thread id"
	var out strings.Builder
	err := chat.Run(context.Background(), cfg, strings.NewReader(""), &out,
		directClients(cfg.API),
	)
	if !errors.Is(err, natsx.ErrInvalidID) {
		t.Fatalf("chat.Run error = %v, want %v", err, natsx.ErrInvalidID)
	}
}

// inputIssuer is a dev issuer that also answers POST /input with a presigned
// link carrying a marker, so a test can prove the CLI never prints it.
type inputIssuer struct {
	mu     sync.Mutex
	names  []string
	bodies [][]byte
}

const linkMarker = "SECRETMARKER-cli"

func (f *inputIssuer) start(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/token":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"token":"test-token","expires_in":900}`)
		case r.Method == http.MethodPost && r.URL.Path == "/message":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"token":"test-token","expires_in":900}`)
		case r.Method == http.MethodPost && r.URL.Path == "/watch":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"token":"watch-token","expires_in":60}`)
		case r.Method == http.MethodPost && r.URL.Path == "/grant":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"url":       "https://s3.example/app-artifacts",
				"fields":    map[string]string{"key": "dev/s-test/grant/${filename}", "policy": "policy"},
				"max_bytes": 1 << 20,
				"expires":   time.Now().Add(time.Hour).UTC().Truncate(time.Second),
				"recipient": "age1testrecipient",
				"identity":  "AGE-SECRET-KEY-TEST",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/input":
			body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
			if err != nil {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			name := r.URL.Query().Get("name")
			f.mu.Lock()
			f.names = append(f.names, name)
			f.bodies = append(f.bodies, body)
			f.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"name":   name,
				"url":    "http://127.0.0.1:18333/app-artifacts/inputs/x/" + name + "?X-Amz-Signature=" + linkMarker,
				"sha256": strings.Repeat("ab", 32),
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// TestAttachWithInputURLsQueuesLink proves --input-urls turns /attach into an
// upload to the dev issuer: the next message carries one InputFile with the
// issuer's link and hash and no inline DevFile, and the REPL never prints the
// link.
func TestAttachWithInputURLsQueuesLink(t *testing.T) {
	t.Chdir(t.TempDir())
	const pdf = "%PDF-1.7 fake\n"
	if err := os.WriteFile("f.pdf", []byte(pdf), 0o600); err != nil {
		t.Fatalf("write attachment: %v", err)
	}
	issuer := &inputIssuer{}
	threads := &fakeThreads{}
	runs := &fakeRuns{events: runEvents()}
	cl := newClients(t, threads, runs)

	cfg := testConfig("http://api.test")
	cfg.Issuer = issuer.start(t)
	cfg.InputURLs = true
	var out strings.Builder
	if err := chat.Run(context.Background(), cfg,
		strings.NewReader("/attach f.pdf\nconvert it\n/quit\n"), &out, cl); err != nil {
		t.Fatalf("chat.Run: %v", err)
	}

	got, _ := threads.snapshot()
	if got == nil {
		t.Fatal("SendMessage was not called")
	}
	inputs := got.GetInputFiles()
	if len(inputs) != 1 {
		t.Fatalf("input files = %d, want 1", len(inputs))
	}
	if inputs[0].GetName() != "f.pdf" ||
		!strings.Contains(inputs[0].GetUrl(), linkMarker) ||
		inputs[0].GetSha256() != strings.Repeat("ab", 32) {
		t.Errorf("input file = name %q sha256 %q, want f.pdf with the issuer's link and hash",
			inputs[0].GetName(), inputs[0].GetSha256())
	}
	issuer.mu.Lock()
	uploaded := slices.Clone(issuer.names)
	body := ""
	if len(issuer.bodies) > 0 {
		body = string(issuer.bodies[0])
	}
	issuer.mu.Unlock()
	if !slices.Equal(uploaded, []string{"f.pdf"}) || body != pdf {
		t.Errorf("issuer received %v with body %q, want f.pdf with the file", uploaded, body)
	}
	if strings.Contains(out.String(), linkMarker) || strings.Contains(out.String(), "X-Amz") {
		t.Errorf("the REPL printed the link:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "attached f.pdf (link)") {
		t.Errorf("output lacks %q:\n%s", "attached f.pdf (link)", out.String())
	}
}

// TestAttachURLCommand proves /attach-url queues a link as an InputFile, with
// the name taken from the URL path or given explicitly, and refuses a URL with
// no file name. The URL is never echoed.
// TestInputErrorsShownAsSent shows the gateway's input-file errors as they
// are; only the real run-in-progress refusal gets the friendly wording.
func TestInputErrorsShownAsSent(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{
			connect.NewError(connect.CodeFailedPrecondition, errors.New(`input "x.pdf": the link was refused or has expired`)),
			`input "x.pdf": the link was refused or has expired`,
		},
		{
			connect.NewError(connect.CodeUnavailable, errors.New(`input "x.pdf": could not be downloaded`)),
			`input "x.pdf": could not be downloaded`,
		},
		{
			connect.NewError(connect.CodeFailedPrecondition, errors.New("run in progress")),
			"a run is still in progress in this thread",
		},
	}
	for _, c := range cases {
		threads := &fakeThreads{err: c.err}
		cl := newClients(t, threads, &fakeRuns{})
		var out strings.Builder
		if err := chat.Run(context.Background(), testConfig("http://api.test"),
			strings.NewReader("hello\n/quit\n"), &out, cl); err != nil {
			t.Fatalf("chat.Run: %v", err)
		}
		if !strings.Contains(out.String(), c.want) {
			t.Errorf("error %v shown as:\n%s\nwant it to contain %q", c.err, out.String(), c.want)
		}
	}
}

func TestAttachURLCommand(t *testing.T) {
	const digest = "abababababababababababababababababababababababababababababababab"
	tests := []struct {
		name  string
		line  string
		want  string
		usage bool
	}{
		{name: "name from path", line: "/attach-url https://h/p/a.pdf?sig=" + linkMarker + " " + digest, want: "a.pdf"},
		{name: "explicit name", line: "/attach-url https://h/p/a.pdf?sig=" + linkMarker + " b.pdf sha256:" + digest, want: "b.pdf"},
		{name: "no sha256", line: "/attach-url https://h/p/a.pdf?sig=" + linkMarker, usage: true},
		{name: "bad sha256", line: "/attach-url https://h/p/a.pdf?sig=" + linkMarker + " a.pdf not-a-digest", usage: true},
		{name: "no file name", line: "/attach-url https://h/", usage: true},
		{name: "no url", line: "/attach-url", usage: true},
		{name: "bad explicit name", line: "/attach-url https://h/p/a.pdf ../x " + digest, usage: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			threads := &fakeThreads{}
			runs := &fakeRuns{events: runEvents()}
			cl := newClients(t, threads, runs)
			var out strings.Builder
			if err := chat.Run(context.Background(), testConfig("http://api.test"),
				strings.NewReader(tt.line+"\nhi\n/quit\n"), &out, cl); err != nil {
				t.Fatalf("chat.Run: %v", err)
			}
			got, _ := threads.snapshot()
			if got == nil {
				t.Fatal("SendMessage was not called")
			}
			if strings.Contains(out.String(), linkMarker) {
				t.Errorf("the REPL printed the link:\n%s", out.String())
			}
			if tt.usage {
				if !strings.Contains(out.String(), "usage: /attach-url") {
					t.Errorf("output lacks the usage line:\n%s", out.String())
				}
				if n := len(got.GetInputFiles()); n != 0 {
					t.Errorf("input files = %d, want none after a refused /attach-url", n)
				}
				return
			}
			inputs := got.GetInputFiles()
			if len(inputs) != 1 || inputs[0].GetName() != tt.want {
				t.Fatalf("input files = %v, want one named %q", len(inputs), tt.want)
			}
			if !strings.Contains(inputs[0].GetUrl(), linkMarker) {
				t.Error("the queued input does not carry the URL as given")
			}
			if inputs[0].GetSha256() != digest {
				t.Errorf("queued input sha256 = %q, want %q", inputs[0].GetSha256(), digest)
			}
			if !strings.Contains(out.String(), "attached "+tt.want+" (link)") {
				t.Errorf("output lacks %q:\n%s", "attached "+tt.want+" (link)", out.String())
			}
		})
	}
}

// TestWatchUsesAppWatchToken proves the chat's WatchRun request carries the
// dev issuer's app watch token for the run as a Bearer token, fresh per watch,
// and that nothing in the turn asks for a legacy run token.
func TestWatchUsesAppWatchToken(t *testing.T) {
	runs := &fakeRuns{events: runEvents()}
	cl := newClients(t, &fakeThreads{}, runs)

	var out strings.Builder
	if err := chat.Run(context.Background(), testConfig("http://api.test"),
		strings.NewReader("hi\nagain\n/quit\n"), &out, cl); err != nil {
		t.Fatalf("chat.Run: %v", err)
	}
	runs.mu.Lock()
	auths := append([]string(nil), runs.watchAuths...)
	runs.mu.Unlock()
	if want := []string{"Bearer watch-token", "Bearer watch-token"}; !slices.Equal(auths, want) {
		t.Errorf("WatchRun authorization = %q, want %q", auths, want)
	}
	want := []map[string]any{{"tenant": "dev", "run": "r1"}, {"tenant": "dev", "run": "r1"}}
	if got := issuerLog.at("/watch"); !reflect.DeepEqual(got, want) {
		t.Errorf("watch-token requests = %v, want one per watch: %v", got, want)
	}
	if n := len(issuerLog.at("/token")); n != 0 {
		t.Errorf("run-token requests = %d, want 0", n)
	}
	if strings.Contains(out.String(), "watch-token") {
		t.Error("the watch token was printed")
	}
}

// TestApprovalIsAppSigned proves an answer to an approval is an app-signed
// approval command: the issuer is asked for one with the run's thread, mjti,
// run, approval, action hash, approver, decision and phrase, and Approve
// carries it as app_approval with no run token.
func TestApprovalIsAppSigned(t *testing.T) {
	runs := &fakeRuns{events: destructiveApprovalRequest()}
	cl := newClients(t, &fakeThreads{}, runs)

	var out strings.Builder
	if err := chat.Run(context.Background(), testConfig("http://api.test"),
		strings.NewReader("hi\ny\ndelete 7\n/quit\n"), &out, cl); err != nil {
		t.Fatalf("chat.Run: %v", err)
	}
	runs.mu.Lock()
	appApprovals := append([]string(nil), runs.appApprovals...)
	approveAuths := append([]string(nil), runs.approveAuths...)
	runs.mu.Unlock()
	if want := []string{"approval-token"}; !slices.Equal(appApprovals, want) {
		t.Fatalf("Approve app_approval = %q, want %q", appApprovals, want)
	}
	if want := []string{""}; !slices.Equal(approveAuths, want) {
		t.Errorf("Approve authorization = %q, want none", approveAuths)
	}
	want := []map[string]any{{
		"tenant": "dev", "thread": "s-test", "mjti": "mjti-test", "run": "r1", "approval": "aw-2",
		"action_hash": actionHash("mcp_notes_delete", `{"id":"7"}`), "approver": "dev",
		"decision": "approve", "confirmation": "delete 7",
	}}
	if got := issuerLog.at("/approval"); !reflect.DeepEqual(got, want) {
		t.Errorf("approval requests = %v, want %v", got, want)
	}
	if n := len(issuerLog.at("/token")); n != 0 {
		t.Errorf("run-token requests = %d, want 0", n)
	}
}

// TestApprovalDeniedIsAppSigned proves a "no" is signed as a reject.
func TestApprovalDeniedIsAppSigned(t *testing.T) {
	runs := &fakeRuns{events: approvalRequest()}
	cl := newClients(t, &fakeThreads{}, runs)
	var out strings.Builder
	if err := chat.Run(context.Background(), testConfig("http://api.test"),
		strings.NewReader("hi\nn\n/quit\n"), &out, cl); err != nil {
		t.Fatalf("chat.Run: %v", err)
	}
	asked := issuerLog.at("/approval")
	if len(asked) != 1 || asked[0]["decision"] != "reject" || asked[0]["confirmation"] != "" {
		t.Errorf("approval requests = %v, want one reject without a phrase", asked)
	}
}

// TestApprovalWithWrongHashIsNotAnswered proves the CLI signs nothing for an
// approval whose action hash it cannot reproduce from the tool and arguments,
// and asks no question it would not act on.
func TestApprovalWithWrongHashIsNotAnswered(t *testing.T) {
	ts := timestamppb.New(time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC))
	threads := &fakeThreads{}
	runs := &fakeRuns{events: []*v1.RunEvent{
		{
			Type: "CUSTOM", StepId: "t1-0", Ts: ts,
			PayloadJson: `{"name":"approval.requested","approval_id":"aw-1","tool":"mcp_notes_create","arguments":{"title":"test"},"action_hash":"` +
				actionHash("mcp_notes_create", `{"title":"other"}`) + `","timeout_sec":600}`,
		},
		{Type: "RUN_FINISHED", PayloadJson: `{"final":"done"}`, Ts: ts},
	}}
	cl := newClients(t, threads, runs)
	var out strings.Builder
	if err := chat.Run(context.Background(), testConfig("http://api.test"),
		strings.NewReader("hi\n/quit\n"), &out, cl); err != nil {
		t.Fatalf("chat.Run: %v", err)
	}
	if strings.Contains(out.String(), "[y/N]") {
		t.Errorf("a refused approval still asked:\n%s", out.String())
	}
	if n := len(issuerLog.at("/approval")); n != 0 {
		t.Errorf("approval requests = %d, want 0", n)
	}
	if got := runs.answers(); len(got) != 0 {
		t.Errorf("Approve calls = %+v, want none", got)
	}
	if !strings.Contains(out.String(), "does not match its tool and arguments") {
		t.Errorf("output lacks the hash refusal:\n%s", out.String())
	}
	if n := len(threads.sendRequests()); n != 1 {
		t.Errorf("SendMessage calls = %d, want 1: the answer must not become a message", n)
	}
}

// TestModelsUseAppCatalog proves /models reads the app protocol's catalog with
// no credential and marks an unavailable model.
func TestModelsUseAppCatalog(t *testing.T) {
	threads := &fakeThreads{models: []string{"a", "b"}, defaultModel: "a", unavailable: "b"}
	cl := newClients(t, threads, &fakeRuns{})
	var out strings.Builder
	if err := chat.Run(context.Background(), testConfig("http://api.test"),
		strings.NewReader("/models\n/quit\n"), &out, cl); err != nil {
		t.Fatalf("chat.Run: %v", err)
	}
	for _, want := range []string{"* a\n", "  b (unavailable)\n"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
	threads.mu.Lock()
	auths := append([]string(nil), threads.listAuths...)
	threads.mu.Unlock()
	if want := []string{""}; !slices.Equal(auths, want) {
		t.Errorf("ListModels authorization = %q, want none", auths)
	}
	if n := len(issuerLog.at("/token")); n != 0 {
		t.Errorf("run-token requests = %d, want 0", n)
	}
}

// TestUnauthenticatedShowsGatewayReason proves an app-path refusal shows the
// gateway's own safe reason and no longer blames a run token.
func TestUnauthenticatedShowsGatewayReason(t *testing.T) {
	threads := &fakeThreads{err: connect.NewError(connect.CodeUnauthenticated, errors.New("the message token was refused"))}
	cl := newClients(t, threads, &fakeRuns{})
	var out strings.Builder
	if err := chat.Run(context.Background(), testConfig("http://api.test"),
		strings.NewReader("hi\n/quit\n"), &out, cl); err != nil {
		t.Fatalf("chat.Run: %v", err)
	}
	if !strings.Contains(out.String(), "the message token was refused") {
		t.Errorf("output lacks the gateway's reason:\n%s", out.String())
	}
	if strings.Contains(out.String(), "run token") {
		t.Errorf("output still blames a run token:\n%s", out.String())
	}
}

// TestYesDoesNotAutoApproveAHashMismatch proves --yes (and --yes-destructive)
// never prints "(auto-approved)" or signs anything for an approval whose
// action hash the CLI cannot reproduce; it shows the refusal instead.
func TestYesDoesNotAutoApproveAHashMismatch(t *testing.T) {
	ts := timestamppb.New(time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC))
	runs := &fakeRuns{events: []*v1.RunEvent{
		{
			Type: "CUSTOM", StepId: "t1-0", Ts: ts,
			PayloadJson: `{"name":"approval.requested","approval_id":"aw-1","tool":"mcp_notes_create","arguments":{"title":"test"},"action_hash":"` +
				actionHash("mcp_notes_create", `{"title":"other"}`) + `","timeout_sec":600}`,
		},
		{Type: "RUN_FINISHED", PayloadJson: `{"final":"done"}`, Ts: ts},
	}}
	cl := newClients(t, &fakeThreads{}, runs)
	cfg := testConfig("http://api.test")
	cfg.Yes, cfg.YesDestructive = true, true
	var out strings.Builder
	if err := chat.Run(context.Background(), cfg, strings.NewReader("hi\n/quit\n"), &out, cl); err != nil {
		t.Fatalf("chat.Run: %v", err)
	}
	if strings.Contains(out.String(), "auto-approved") {
		t.Errorf("--yes auto-approved a hash mismatch:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "not answering: the approval request's action hash does not match") {
		t.Errorf("output lacks the mismatch refusal:\n%s", out.String())
	}
	if n := len(issuerLog.at("/approval")); n != 0 {
		t.Errorf("approval requests = %d, want 0", n)
	}
	if got := runs.answers(); len(got) != 0 {
		t.Errorf("Approve calls = %+v, want none", got)
	}
}

// TestApprovalPromptShowsTheWholeCanonicalAction proves the chat's prompt
// shows the full canonical arguments, so a long first field cannot hide "id",
// and that answering yes signs the action hash of exactly those arguments.
func TestApprovalPromptShowsTheWholeCanonicalAction(t *testing.T) {
	ts := timestamppb.New(time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC))
	long := strings.Repeat("a", 500)
	args := `{"body":"` + long + `","id":"42"}`
	runs := &fakeRuns{events: []*v1.RunEvent{
		{
			Type: "CUSTOM", StepId: "t1-0", Ts: ts,
			PayloadJson: `{"name":"approval.requested","approval_id":"aw-1","tool":"mcp_notes_delete","arguments":` + args +
				`,"action_hash":"` + actionHash("mcp_notes_delete", args) + `","timeout_sec":600}`,
		},
		{Type: "RUN_FINISHED", PayloadJson: `{"final":"done"}`, Ts: ts},
	}}
	cl := newClients(t, &fakeThreads{}, runs)
	var out strings.Builder
	if err := chat.Run(context.Background(), testConfig("http://api.test"), strings.NewReader("hi\ny\n/quit\n"), &out, cl); err != nil {
		t.Fatalf("chat.Run: %v", err)
	}
	want := `? approve mcp_notes_delete {"body":"` + long + `","id":"42"}  [y/N] `
	if !strings.Contains(out.String(), want) {
		t.Fatalf("the prompt does not show the whole canonical action:\n%s", out.String())
	}
	asked := issuerLog.at("/approval")
	if len(asked) != 1 || asked[0]["action_hash"] != actionHash("mcp_notes_delete", args) || asked[0]["decision"] != "approve" {
		t.Errorf("approval requests = %v, want one approve of the shown action", asked)
	}
}
