package client_test

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/laenenai/agent-runtime/sdk/go/client"
	"github.com/laenenai/agent-runtime/sdk/go/core"
	threadsv1 "github.com/laenenai/agent-runtime/sdk/go/gen/laenenai/agentruntime/threads/v1"
	threadsconnect "github.com/laenenai/agent-runtime/sdk/go/gen/laenenai/agentruntime/threads/v1/v1connect"
	runtimev1 "github.com/laenenai/agent-runtime/sdk/go/gen/laenenai/agentruntime/v1"
)

type modelsService struct {
	threadsconnect.UnimplementedThreadServiceHandler
	mu    sync.Mutex
	auths []string
	err   error
}

func (s *modelsService) ListModels(_ context.Context, req *connect.Request[threadsv1.ListModelsRequest]) (*connect.Response[threadsv1.ListModelsResponse], error) {
	s.mu.Lock()
	s.auths = append(s.auths, req.Header().Get("Authorization"))
	s.mu.Unlock()
	if s.err != nil {
		return nil, s.err
	}
	return connect.NewResponse(&threadsv1.ListModelsResponse{
		Models: []*threadsv1.ModelInfo{
			{Name: "local-small", Class: threadsv1.ModelClass_MODEL_CLASS_LOCAL, Available: true},
			{Name: "public-large", Class: threadsv1.ModelClass_MODEL_CLASS_PUBLIC},
		},
		DefaultModel: "local-small",
	}), nil
}

// TestClientListModels proves ListModels returns the deployment's catalog as
// the runtime sent it and attaches no signed object: the app authenticates by
// its client certificate (contract §2.11).
func TestClientListModels(t *testing.T) {
	t.Parallel()

	svc := &modelsService{}
	_, handler := threadsconnect.NewThreadServiceHandler(svc)
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	c, err := client.New(srv.URL)
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	res, err := c.ListModels(context.Background())
	if err != nil {
		t.Fatalf("ListModels: %v", err)
	}
	if res.GetDefaultModel() != "local-small" || len(res.GetModels()) != 2 ||
		res.GetModels()[0].GetName() != "local-small" || !res.GetModels()[0].GetAvailable() ||
		res.GetModels()[1].GetName() != "public-large" || res.GetModels()[1].GetAvailable() {
		t.Fatalf("ListModels = %v, want the served catalog in order", res)
	}
	svc.mu.Lock()
	defer svc.mu.Unlock()
	if len(svc.auths) != 1 || svc.auths[0] != "" {
		t.Fatalf("Authorization headers = %q, want one call with none", svc.auths)
	}
}

// TestClientListModelsError proves a refusal reaches the caller with its
// Connect code.
func TestClientListModelsError(t *testing.T) {
	t.Parallel()

	svc := &modelsService{err: connect.NewError(connect.CodePermissionDenied, errors.New("no pin"))}
	_, handler := threadsconnect.NewThreadServiceHandler(svc)
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	c, err := client.New(srv.URL)
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	if _, err := c.ListModels(context.Background()); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("ListModels error = %v, want permission_denied", err)
	}
}

// digestRequest is a SendMessage request with messages, input links and an
// output grant whose fields are not in name order.
func digestRequest() client.SendMessageRequest {
	return client.SendMessageRequest{
		ThreadID: testThread,
		Messages: []*runtimev1.Message{
			{Id: "m1", Role: "user", Content: "attach these"},
			{
				Id: "m2", Role: "assistant",
				ToolCalls: []*runtimev1.ToolCall{{Id: "c1", Name: "read", ArgumentsJson: `{"path":"a.txt"}`}},
			},
			{Id: "m3", Role: "tool", Content: "ok", ToolCallId: "c1", Label: "internal"},
		},
		InputFiles: []*runtimev1.InputFile{
			{Name: "b.txt", Url: "https://s3.example/b", Sha256: strings.Repeat("b", 64), Level: "public"},
			{Name: "a.txt", Url: "https://s3.example/a", Sha256: strings.Repeat("a", 64), Level: "internal", Compartments: []string{"z", "a", "z"}},
		},
		OutputGrant: &threadsv1.OutputGrant{
			Url:       "https://s3.example/app-artifacts",
			Fields:    []*threadsv1.FormField{{Name: "policy", Value: "p"}, {Name: "key", Value: "runs/x"}},
			MaxBytes:  1 << 20,
			Expires:   timestamppb.New(time.Unix(1_700_000_900, 0)),
			Recipient: "age1qqqq",
		},
		Iss:             testIss,
		Aud:             testAud,
		Sub:             testSub,
		Tenant:          testTenant,
		SettingsVersion: testSettings,
		JTI:             "msg_jti_digests",
		Now:             time.Unix(1_700_000_000, 0),
	}
}

// TestSendMessageRequestDigests proves Digests names exactly what the message
// token SendMessage signs for the same request: an app that signs elsewhere
// (a token service, an HSM) gets the digests the runtime recomputes.
func TestSendMessageRequestDigests(t *testing.T) {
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

	req := digestRequest()
	got, err := req.Digests()
	if err != nil {
		t.Fatalf("Digests: %v", err)
	}
	if _, err := c.SendMessage(context.Background(), signer, req); err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	captured.mu.Lock()
	token := strings.TrimPrefix(captured.token, "Bearer ")
	captured.mu.Unlock()
	claims := decodePart(t, token, 1)
	want := client.MessageDigests{
		Messages: claims["messages"].(string),
		Inputs:   claims["inputs"].(string),
		Outputs:  claims["outputs"].(string),
	}
	if got != want {
		t.Fatalf("Digests = %+v, want the signed token's %+v", got, want)
	}
	for name, d := range map[string]string{"messages": got.Messages, "inputs": got.Inputs, "outputs": got.Outputs} {
		if !strings.HasPrefix(d, "sha256:") || len(d) != len("sha256:")+64 {
			t.Fatalf("%s digest %q is not a digest", name, d)
		}
	}
}

// TestSendMessageRequestDigestsOmitAbsent proves a request without input files
// or an output grant has empty inputs and outputs digests, which the token
// then omits.
func TestSendMessageRequestDigestsOmitAbsent(t *testing.T) {
	t.Parallel()

	req := digestRequest()
	req.InputFiles, req.OutputGrant = nil, nil
	got, err := req.Digests()
	if err != nil {
		t.Fatalf("Digests: %v", err)
	}
	if got.Messages == "" || got.Inputs != "" || got.Outputs != "" {
		t.Fatalf("Digests = %+v, want only a messages digest", got)
	}
	want, err := core.MessagesDigest([]core.DigestMessage{
		{ID: "m1", Role: "user", Content: "attach these", ToolCalls: []core.ToolCall{}},
		{ID: "m2", Role: "assistant", ToolCalls: []core.ToolCall{{ID: "c1", Name: "read", ArgumentsJSON: `{"path":"a.txt"}`}}},
		{ID: "m3", Role: "tool", Content: "ok", ToolCallID: "c1", Label: "internal", ToolCalls: []core.ToolCall{}},
	})
	if err != nil {
		t.Fatalf("MessagesDigest: %v", err)
	}
	if got.Messages != want {
		t.Fatalf("messages digest = %s, want %s", got.Messages, want)
	}
}

// TestSendMessageRequestDigestsRefuseBadGrant proves an output grant the
// runtime would refuse (sub-second expiry) is refused before anything is
// signed, without echoing the grant.
func TestSendMessageRequestDigestsRefuseBadGrant(t *testing.T) {
	t.Parallel()

	req := digestRequest()
	req.OutputGrant.Expires = timestamppb.New(time.Unix(1_700_000_900, 5))
	_, err := req.Digests()
	if err == nil {
		t.Fatal("Digests accepted an output grant with a sub-second expiry")
	}
	if strings.Contains(err.Error(), "s3.example") || strings.Contains(err.Error(), "runs/x") {
		t.Fatalf("error %q echoes the grant", err)
	}
}
