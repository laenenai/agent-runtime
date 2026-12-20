package apigw_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"connectrpc.com/connect"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/apigw"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/authn/authtest"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// The gateway tests share one run-token issuer: one JWKS endpoint for the whole
// test binary, started before the tests and stopped after them. A token is
// minted per request, so no test depends on another's jti.
var (
	testRunIssuer *authtest.Issuer
	testJWKSURL   string
)

// TestMain owns the issuer's lifetime, which no single test can: the JWKS
// server has to outlive every t.Parallel test that fetches from it.
func TestMain(m *testing.M) {
	iss, err := authtest.New()
	if err != nil {
		fmt.Fprintf(os.Stderr, "apigw_test: run token issuer: %v\n", err)
		os.Exit(1)
	}
	data, err := iss.JWKS()
	if err != nil {
		fmt.Fprintf(os.Stderr, "apigw_test: jwks: %v\n", err)
		os.Exit(1)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(data)
	}))
	testRunIssuer = iss
	testJWKSURL = srv.URL

	code := m.Run()
	srv.Close()
	os.Exit(code)
}

// tokenFor mints a run token for one tenant and thread. A fresh jti per call
// keeps each request independently acceptable.
func tokenFor(t *testing.T, tenant, thread string) string {
	t.Helper()
	return mintToken(t, authn.RunClaims{
		Subject: "u1",
		Tenant:  tenant,
		Space:   "sp1",
		Thread:  thread,
		Label:   "internal",
		Roles:   []string{"member"},
	}, authtest.Options{})
}

// mintToken mints a token with the given claims and options.
func mintToken(t *testing.T, claims authn.RunClaims, o authtest.Options) string {
	t.Helper()
	raw, err := testRunIssuer.Mint(claims, o)
	if err != nil {
		t.Fatalf("mint a run token: %v", err)
	}
	return raw
}

// withDev attaches a valid run token for tenant to one request. The thread is
// the one every test that does not care uses.
func withDev[T any](t *testing.T, req *connect.Request[T], tenant string) *connect.Request[T] {
	t.Helper()
	return withBearer(req, tokenFor(t, tenant, "s1"))
}

// withBearer attaches a token verbatim, for a test that mints its own.
func withBearer[T any](req *connect.Request[T], token string) *connect.Request[T] {
	req.Header().Set("Authorization", "Bearer "+token)
	return req
}

// TestRequestsWithoutTokenRejected proves no RPC of the public API works
// without a verified run token: neither the removed dev headers nor a token
// minted for another audience is authentication.
func TestRequestsWithoutTokenRejected(t *testing.T) {
	t.Parallel()
	fs := &fakeSender{runID: "r1"}
	c := newClients(t, apigw.Config{DevAuth: true}, nil, fs)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	tests := []struct {
		name string
		call func() error
	}{
		{
			name: "SendMessage",
			call: func() error {
				_, err := c.threads.SendMessage(ctx, connect.NewRequest(&v1.SendMessageRequest{
					ThreadId: "s1", Messages: userMessages("hi"),
				}))
				return err
			},
		},
		{
			name: "ListModels",
			call: func() error {
				_, err := c.threads.ListModels(ctx, connect.NewRequest(&v1.ListModelsRequest{}))
				return err
			},
		},
		{
			name: "EndThread",
			call: func() error {
				_, err := c.threads.EndThread(ctx, connect.NewRequest(&v1.EndThreadRequest{ThreadId: "s1"}))
				return err
			},
		},
		{
			name: "GetArtifact",
			call: func() error {
				stream, err := c.threads.GetArtifact(ctx, connect.NewRequest(&v1.GetArtifactRequest{
					ThreadId: "s1", Path: "out/a.txt",
				}))
				if err == nil {
					for stream.Receive() {
					}
					err = stream.Err()
				}
				return err
			},
		},
		{
			name: "WatchRun",
			call: func() error {
				stream, err := c.runs.WatchRun(ctx, connect.NewRequest(&v1.WatchRunRequest{RunId: "r1"}))
				if err == nil {
					for stream.Receive() {
					}
					err = stream.Err()
				}
				return err
			},
		},
		{
			name: "CancelRun",
			call: func() error {
				_, err := c.runs.CancelRun(ctx, connect.NewRequest(&v1.CancelRunRequest{RunId: "r1"}))
				return err
			},
		},
		{
			name: "Approve",
			call: func() error {
				_, err := c.runs.Approve(ctx, connect.NewRequest(&v1.ApproveRequest{
					RunId: "r1", ApprovalId: "aw1", Approved: true,
				}))
				return err
			},
		},
		{
			name: "the dev headers alone",
			call: func() error {
				req := connect.NewRequest(&v1.SendMessageRequest{
					ThreadId: "s1", Messages: userMessages("hi"),
				})
				req.Header().Set("X-Tenant", "t1")
				req.Header().Set("X-User", "u1")
				_, err := c.threads.SendMessage(ctx, req)
				return err
			},
		},
		{
			name: "a tool token presented as a run token",
			call: func() error {
				raw := mintToken(t, authn.RunClaims{
					Subject: "u1", Tenant: "t1", Space: "sp1", Thread: "s1",
				}, authtest.Options{Audience: "toolsd"})
				_, err := c.threads.SendMessage(ctx, withBearer(connect.NewRequest(&v1.SendMessageRequest{
					ThreadId: "s1", Messages: userMessages("hi"),
				}), raw))
				return err
			},
		},
		{
			name: "a token that is not a JWS",
			call: func() error {
				_, err := c.threads.SendMessage(ctx, withBearer(connect.NewRequest(&v1.SendMessageRequest{
					ThreadId: "s1", Messages: userMessages("hi"),
				}), "not-a-token"))
				return err
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.call()
			if code := connect.CodeOf(err); code != connect.CodeUnauthenticated {
				t.Fatalf("code = %v, want Unauthenticated (err: %v)", code, err)
			}
		})
	}
	if got := fs.snapshot(); got.service != "" {
		t.Errorf("an unauthenticated request reached %s/%s/%s", got.service, got.key, got.handler)
	}
}

// TestThreadMismatchRejected proves a token minted for one thread cannot start
// a run in another: the request's thread_id is a check, never the source.
func TestThreadMismatchRejected(t *testing.T) {
	t.Parallel()
	fs := &fakeSender{runID: "r1"}
	c := newClients(t, apigw.Config{DevAuth: true}, nil, fs)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	_, err := c.threads.SendMessage(ctx, withBearer(connect.NewRequest(&v1.SendMessageRequest{
		ThreadId: "s2",
		Messages: userMessages("hi"),
	}), tokenFor(t, "t1", "s1")))
	if code := connect.CodeOf(err); code != connect.CodePermissionDenied {
		t.Fatalf("code = %v, want PermissionDenied (err: %v)", code, err)
	}
	if got := fs.snapshot(); got.service != "" {
		t.Errorf("Thread was called for a mismatched thread: %s/%s/%s", got.service, got.key, got.handler)
	}

	// The same token with no thread_id uses the token's own thread, so a client
	// that leaves it out is not refused.
	if _, err := c.threads.SendMessage(ctx, withBearer(connect.NewRequest(&v1.SendMessageRequest{
		Messages: userMessages("hi"),
	}), tokenFor(t, "t1", "s1"))); err != nil {
		t.Fatalf("SendMessage without a thread id: %v", err)
	}
	wantKey := agent.ThreadKey(tenancy.KeyFor(authtest.DefaultIssuer, "t1"), "s1")
	if got := fs.snapshot(); got.target != wantKey {
		t.Errorf("Thread key = %q, want %q", got.target, wantKey)
	}
}

// TestSendMessagePassesTokenClaims proves the verified claims, not a request
// header, are what the run receives: tenant, user, space, roles, label and
// skills all reach SendInput.
func TestSendMessagePassesTokenClaims(t *testing.T) {
	t.Parallel()
	fs := &fakeSender{runID: "r1"}
	c := newClients(t, apigw.Config{DevAuth: true}, nil, fs)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	raw := mintToken(t, authn.RunClaims{
		Subject: "u7",
		Tenant:  "t1",
		Space:   "sp9",
		Thread:  "s1",
		Label:   "confidential",
		Roles:   []string{"member", "approver"},
		Skills: []authn.SkillRef{
			{Name: "contract-review", Hash: "sha256:abc", URL: "https://skills.example/b?sig=secret"},
		},
	}, authtest.Options{})
	if _, err := c.threads.SendMessage(ctx, withBearer(connect.NewRequest(&v1.SendMessageRequest{
		ThreadId: "s1", Messages: userMessages("hi"),
	}), raw)); err != nil {
		t.Fatalf("SendMessage: %v", err)
	}

	got := fs.snapshot().in
	if got.Tenant != "t1" || got.User != "u7" || got.Space != "sp9" || got.Label != "confidential" {
		t.Errorf("input identity = tenant %q user %q space %q label %q, want t1/u7/sp9/confidential",
			got.Tenant, got.User, got.Space, got.Label)
	}
	if len(got.Roles) != 2 || got.Roles[0] != "member" || got.Roles[1] != "approver" {
		t.Errorf("roles = %v, want [member approver]", got.Roles)
	}
	if len(got.Skills) != 1 || got.Skills[0].Name != "contract-review" {
		t.Errorf("skills = %v, want contract-review", got.Skills)
	}
}
