package client_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/laenenai/agent-runtime/sdk/go/client"
	"github.com/laenenai/agent-runtime/sdk/go/core"
	threadsv1 "github.com/laenenai/agent-runtime/sdk/go/gen/laenenai/agentruntime/threads/v1"
	threadsconnect "github.com/laenenai/agent-runtime/sdk/go/gen/laenenai/agentruntime/threads/v1/v1connect"
	runtimev1 "github.com/laenenai/agent-runtime/sdk/go/gen/laenenai/agentruntime/v1"
)

const (
	testIss      = "https://app.example"
	testAud      = "agent-runtime:test"
	testSub      = "idn_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
	testTenant   = "org_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
	testThread   = "thr_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
	testSettings = uint64(3)
)

type capturedSend struct {
	mu    sync.Mutex
	req   *threadsv1.SendMessageRequest
	token string
}

type threadService struct {
	threadsconnect.UnimplementedThreadServiceHandler
	captured *capturedSend
}

func (s *threadService) SendMessage(_ context.Context, req *connect.Request[threadsv1.SendMessageRequest]) (*connect.Response[threadsv1.SendMessageResponse], error) {
	s.captured.mu.Lock()
	s.captured.req = req.Msg
	s.captured.token = req.Header().Get("Authorization")
	s.captured.mu.Unlock()
	return connect.NewResponse(&threadsv1.SendMessageResponse{RunId: "run_1"}), nil
}

func testSigner(t *testing.T) *core.Signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	s, err := core.NewSigner(key, "app-signing-kid")
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	return s
}

func decodePart(t *testing.T, raw string, index int) map[string]any {
	t.Helper()
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		t.Fatalf("token has %d parts, want 3", len(parts))
	}
	data, err := base64.RawURLEncoding.DecodeString(parts[index])
	if err != nil {
		t.Fatalf("decode token part %d: %v", index, err)
	}
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatalf("unmarshal token part %d: %v", index, err)
	}
	return out
}

// TestClientSendMessageSignsDigests proves SendMessage derives the message
// token's messages digest from exactly the messages in the request.
func TestClientSendMessageSignsDigests(t *testing.T) {
	t.Parallel()

	signer := testSigner(t)
	captured := &capturedSend{}
	_, handler := threadsconnect.NewThreadServiceHandler(&threadService{captured: captured})
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	c, err := client.New(srv.URL)
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	now := time.Unix(1_700_000_000, 0).UTC()
	messages := []*runtimev1.Message{
		{
			Id:      "m1",
			Role:    "assistant",
			Content: "calling a tool",
			ToolCalls: []*runtimev1.ToolCall{{
				Id:            "call_1",
				Name:          "write_file",
				ArgumentsJson: `{"path":"report.md"}`,
			}},
		},
		{
			Id:         "m2",
			Role:       "tool",
			Content:    "ok",
			ToolCallId: "call_1",
			Label:      "internal",
		},
		{
			Id:      "m3",
			Role:    "user",
			Content: "and now summarise",
		},
	}
	res, err := c.SendMessage(context.Background(), signer, client.SendMessageRequest{
		ThreadID:        testThread,
		Messages:        messages,
		Iss:             testIss,
		Aud:             testAud,
		Sub:             testSub,
		Tenant:          testTenant,
		SettingsVersion: testSettings,
		Now:             now,
		JTI:             "msg_jti_1",
	})
	if err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	if res.GetRunId() != "run_1" {
		t.Fatalf("RunId = %q, want run_1", res.GetRunId())
	}

	captured.mu.Lock()
	req := captured.req
	auth := captured.token
	captured.mu.Unlock()

	if req.GetThreadId() != testThread {
		t.Fatalf("request thread_id = %q, want %q", req.GetThreadId(), testThread)
	}
	if len(req.GetMessages()) != len(messages) {
		t.Fatalf("request messages = %d, want %d", len(req.GetMessages()), len(messages))
	}
	for i, want := range messages {
		got := req.GetMessages()[i]
		if got.GetId() != want.GetId() || got.GetRole() != want.GetRole() ||
			got.GetContent() != want.GetContent() || got.GetToolCallId() != want.GetToolCallId() ||
			got.GetLabel() != want.GetLabel() || len(got.GetToolCalls()) != len(want.GetToolCalls()) {
			t.Fatalf("request message %d = %v, want %v", i, got, want)
		}
	}

	const prefix = "Bearer "
	if !strings.HasPrefix(auth, prefix) {
		t.Fatalf("Authorization = %q, want Bearer token", auth)
	}
	token := strings.TrimPrefix(auth, prefix)
	header := decodePart(t, token, 0)
	if header["typ"] != core.TypMessage || header["alg"] != "ES256" || header["kid"] != "app-signing-kid" {
		t.Fatalf("token header = %v, want ES256 app-message+jwt with app-signing-kid", header)
	}
	claims := decodePart(t, token, 1)
	if claims["iss"] != testIss || claims["aud"] != testAud || claims["sub"] != testSub ||
		claims["tenant"] != testTenant || claims["thread"] != testThread ||
		claims["settings_version"] != float64(testSettings) || claims["jti"] != "msg_jti_1" {
		t.Fatalf("token claims do not match request: %v", claims)
	}
	if claims["iat"] != float64(now.Unix()) || claims["exp"] != float64(now.Unix()+900) {
		t.Fatalf("token iat/exp = %v/%v, want %d/%d", claims["iat"], claims["exp"], now.Unix(), now.Unix()+900)
	}

	digestMessages := make([]core.DigestMessage, 0, len(req.GetMessages()))
	for _, m := range req.GetMessages() {
		dm := core.DigestMessage{
			ID:         m.GetId(),
			Role:       m.GetRole(),
			Content:    m.GetContent(),
			ToolCallID: m.GetToolCallId(),
			Label:      m.GetLabel(),
			ToolCalls:  make([]core.ToolCall, 0, len(m.GetToolCalls())),
		}
		for _, call := range m.GetToolCalls() {
			dm.ToolCalls = append(dm.ToolCalls, core.ToolCall{
				ID:            call.GetId(),
				Name:          call.GetName(),
				ArgumentsJSON: call.GetArgumentsJson(),
			})
		}
		digestMessages = append(digestMessages, dm)
	}
	wantDigest, err := core.MessagesDigest(digestMessages)
	if err != nil {
		t.Fatalf("MessagesDigest: %v", err)
	}
	if claims["messages"] != wantDigest {
		t.Fatalf("token messages digest = %v, want %s (digest of the request's messages)", claims["messages"], wantDigest)
	}
	if _, present := claims["inputs"]; present {
		t.Fatal("token carries inputs without input files")
	}
	if _, present := claims["outputs"]; present {
		t.Fatal("token carries outputs without an output grant")
	}
}

func TestClientGetRunStatus(t *testing.T) {
	t.Parallel()

	const heldUntil = "2026-12-18T12:00:00Z"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/laenenai.agentruntime.v1.RunService/GetRunStatus" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodPost || r.Header.Get("Connect-Protocol-Version") != "1" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		var body struct {
			RunID string `json:"runId"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.RunID != "run_1" {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"state":"held","heldUntil":"` + heldUntil + `"}`))
	}))
	t.Cleanup(srv.Close)

	c, err := client.New(srv.URL)
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	status, err := c.GetRunStatus(context.Background(), "run_1")
	if err != nil {
		t.Fatalf("GetRunStatus: %v", err)
	}
	if status.State != "held" {
		t.Fatalf("State = %q, want held", status.State)
	}
	want, _ := time.Parse(time.RFC3339, heldUntil)
	if status.HeldUntil == nil || !status.HeldUntil.Equal(want) {
		t.Fatalf("HeldUntil = %v, want %v", status.HeldUntil, want)
	}
}
