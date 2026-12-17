package apigw_test

import (
	"context"
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"connectrpc.com/connect"

	threadsv1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/threads/v1"
	threadsv1connect "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/threads/v1/v1connect"
	"github.com/laenenai/agent-runtime/internal/apigw"
)

// refusingSender fails any call: a test that reaches Restate from a handler
// that must refuse the request first has found a leak in the check order.
type refusingSender struct{}

func (refusingSender) Call(context.Context, string, string, string, any, any) error {
	return errors.New("apigw_test: unexpected ingress call")
}

func (refusingSender) ResolveAwakeable(context.Context, string, any) error {
	return errors.New("apigw_test: unexpected awakeable resolution")
}

// newKinClients mounts the gateway and returns a client for the Kin-facing
// thread service.
func newKinClients(t *testing.T, cfg apigw.Config, s apigw.ThreadSender) threadsv1connect.ThreadServiceClient {
	t.Helper()
	srv := httptest.NewServer(apigw.New(cfg, nil, s))
	t.Cleanup(srv.Close)
	return threadsv1connect.NewThreadServiceClient(srv.Client(), srv.URL)
}

// TestKinCreateThreadNeedsIssuerRegistry proves the Kin RPCs fail closed when
// the gateway has no issuer registry: a settings document is never trusted on
// its own.
func TestKinCreateThreadNeedsIssuerRegistry(t *testing.T) {
	t.Parallel()
	c := newKinClients(t, apigw.Config{}, refusingSender{})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	_, err := c.CreateThread(ctx, connect.NewRequest(&threadsv1.CreateThreadRequest{
		Settings: "not.a.jws",
	}))
	if code := connect.CodeOf(err); code != connect.CodeUnauthenticated {
		t.Fatalf("code = %v, want Unauthenticated (err: %v)", code, err)
	}

	_, err = c.UpdateThreadSettings(ctx, connect.NewRequest(&threadsv1.UpdateThreadSettingsRequest{
		Settings: "not.a.jws",
	}))
	if code := connect.CodeOf(err); code != connect.CodeUnauthenticated {
		t.Fatalf("code = %v, want Unauthenticated (err: %v)", code, err)
	}
}

// TestKinShredUnimplemented proves the shredding RPCs refuse until the control
// path lands, even for an authenticated caller.
func TestKinShredUnimplemented(t *testing.T) {
	t.Parallel()
	c := newKinClients(t, apigw.Config{}, refusingSender{})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if _, err := c.ShredThread(ctx, connect.NewRequest(&threadsv1.ShredThreadRequest{
		Command: "compact-kin-control-jws",
	})); connect.CodeOf(err) != connect.CodeUnimplemented {
		t.Fatalf("ShredThread code = %v, want Unimplemented (err: %v)", connect.CodeOf(err), err)
	}
	if _, err := c.ShredRun(ctx, connect.NewRequest(&threadsv1.ShredRunRequest{
		Command: "compact-kin-control-jws",
	})); connect.CodeOf(err) != connect.CodeUnimplemented {
		t.Fatalf("ShredRun code = %v, want Unimplemented (err: %v)", connect.CodeOf(err), err)
	}
}
