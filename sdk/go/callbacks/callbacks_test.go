package callbacks_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/laenenai/agent-runtime/sdk/go/callbacks"
	agentsv1 "github.com/laenenai/agent-runtime/sdk/go/gen/app/agents/v1"
	agentsconnect "github.com/laenenai/agent-runtime/sdk/go/gen/app/agents/v1/v1connect"
	connectionsv1 "github.com/laenenai/agent-runtime/sdk/go/gen/app/connections/v1"
	connectionsconnect "github.com/laenenai/agent-runtime/sdk/go/gen/app/connections/v1/v1connect"
	filesv1 "github.com/laenenai/agent-runtime/sdk/go/gen/app/files/v1"
	filesconnect "github.com/laenenai/agent-runtime/sdk/go/gen/app/files/v1/v1connect"
	memoryv1 "github.com/laenenai/agent-runtime/sdk/go/gen/app/memory/v1"
	memoryconnect "github.com/laenenai/agent-runtime/sdk/go/gen/app/memory/v1/v1connect"
	skillsv1 "github.com/laenenai/agent-runtime/sdk/go/gen/app/skills/v1"
	skillsconnect "github.com/laenenai/agent-runtime/sdk/go/gen/app/skills/v1/v1connect"
	threadsv1 "github.com/laenenai/agent-runtime/sdk/go/gen/app/threads/v1"
	threadsconnect "github.com/laenenai/agent-runtime/sdk/go/gen/app/threads/v1/v1connect"
)

var testNow = time.Unix(1_700_000_000, 0).UTC()

func newTestVerifier(t *testing.T, jwksURL string, now func() time.Time) *callbacks.Verifier {
	t.Helper()
	v, err := callbacks.NewVerifier(callbacks.VerifierConfig{
		Issuer:       testIssuer,
		DeploymentID: testDeployment,
		JWKSURL:      jwksURL,
		Now:          now,
	})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	return v
}

type badCallCase struct {
	name  string
	build func(f *fake, cfg callbacks.HandlerConfig) (http.Handler, error)
	call  func(ctx context.Context, hc connect.HTTPClient, baseURL, token string) error
}

func TestCallbackRefusesBadCallToken(t *testing.T) {
	t.Parallel()

	ks := newKeySource(t, newTestKey(t, "runtime-kid"))
	verifier := newTestVerifier(t, ks.url(), func() time.Time { return testNow })
	badToken := signEdToken(t, newTestKey(t, "other-kid"), "runtime-call+jwt",
		callClaims(testNow, testAudience, "skills.search", "runtime", nil))

	cases := []badCallCase{
		{
			name: "context gets thread settings",
			build: func(f *fake, cfg callbacks.HandlerConfig) (http.Handler, error) {
				return callbacks.NewContextHandler(f, f, cfg)
			},
			call: func(ctx context.Context, hc connect.HTTPClient, baseURL, token string) error {
				c := threadsconnect.NewThreadSettingsDeliveryClient(hc, baseURL)
				_, err := c.GetThreadSettings(ctx, requestWithBearer(connect.NewRequest(&threadsv1.GetThreadSettingsRequest{ThreadId: testThread}), token))
				return err
			},
		},
		{
			name: "context gets run context",
			build: func(f *fake, cfg callbacks.HandlerConfig) (http.Handler, error) {
				return callbacks.NewContextHandler(f, f, cfg)
			},
			call: func(ctx context.Context, hc connect.HTTPClient, baseURL, token string) error {
				c := agentsconnect.NewAgentContextClient(hc, baseURL)
				_, err := c.GetRunContext(ctx, requestWithBearer(connect.NewRequest(&agentsv1.GetRunContextRequest{ThreadId: testThread}), token))
				return err
			},
		},
		{
			name: "skills",
			build: func(f *fake, cfg callbacks.HandlerConfig) (http.Handler, error) {
				return callbacks.NewSkillsHandler(f, cfg)
			},
			call: func(ctx context.Context, hc connect.HTTPClient, baseURL, token string) error {
				c := skillsconnect.NewSkillDeliveryClient(hc, baseURL)
				_, err := c.SearchSkills(ctx, requestWithBearer(connect.NewRequest(&skillsv1.SearchSkillsRequest{Query: "x"}), token))
				return err
			},
		},
		{
			name: "memory tools",
			build: func(f *fake, cfg callbacks.HandlerConfig) (http.Handler, error) {
				return callbacks.NewMemoryHandler(f, f, cfg)
			},
			call: func(ctx context.Context, hc connect.HTTPClient, baseURL, token string) error {
				c := memoryconnect.NewMemoryToolsClient(hc, baseURL)
				_, err := c.SearchMemory(ctx, requestWithBearer(connect.NewRequest(&memoryv1.SearchMemoryRequest{Query: "x"}), token))
				return err
			},
		},
		{
			name: "data tools",
			build: func(f *fake, cfg callbacks.HandlerConfig) (http.Handler, error) {
				return callbacks.NewMemoryHandler(f, f, cfg)
			},
			call: func(ctx context.Context, hc connect.HTTPClient, baseURL, token string) error {
				c := memoryconnect.NewDataToolsClient(hc, baseURL)
				_, err := c.DocumentSearch(ctx, requestWithBearer(connect.NewRequest(&memoryv1.DocumentSearchRequest{Query: "x"}), token))
				return err
			},
		},
		{
			name: "landing",
			build: func(f *fake, cfg callbacks.HandlerConfig) (http.Handler, error) {
				return callbacks.NewLandingHandler(f, cfg)
			},
			call: func(ctx context.Context, hc connect.HTTPClient, baseURL, token string) error {
				c := agentsconnect.NewRunLandingClient(hc, baseURL)
				_, err := c.LandRun(ctx, requestWithBearer(connect.NewRequest(&agentsv1.LandRunRequest{RunId: "run_1"}), token))
				return err
			},
		},
		{
			name: "files",
			build: func(f *fake, cfg callbacks.HandlerConfig) (http.Handler, error) {
				return callbacks.NewFilesHandler(f, cfg)
			},
			call: func(ctx context.Context, hc connect.HTTPClient, baseURL, token string) error {
				c := filesconnect.NewFileAccessClient(hc, baseURL)
				_, err := c.GetFileLink(ctx, requestWithBearer(connect.NewRequest(&filesv1.GetFileLinkRequest{}), token))
				return err
			},
		},
		{
			name: "jobs",
			build: func(f *fake, cfg callbacks.HandlerConfig) (http.Handler, error) {
				return callbacks.NewJobsHandler(f, cfg)
			},
			call: func(ctx context.Context, hc connect.HTTPClient, baseURL, token string) error {
				c := filesconnect.NewJobReportsClient(hc, baseURL)
				_, err := c.ReportJobResult(ctx, requestWithBearer(connect.NewRequest(&filesv1.ReportJobResultRequest{JobId: "job_1"}), token))
				return err
			},
		},
		{
			name: "connections",
			build: func(f *fake, cfg callbacks.HandlerConfig) (http.Handler, error) {
				return callbacks.NewConnectionsHandler(f, cfg)
			},
			call: func(ctx context.Context, hc connect.HTTPClient, baseURL, token string) error {
				c := connectionsconnect.NewConnectReportsClient(hc, baseURL)
				_, err := c.ReportConnectCompleted(ctx, requestWithBearer(connect.NewRequest(&connectionsv1.ReportConnectCompletedRequest{}), token))
				return err
			},
		},
		{
			name: "restore",
			build: func(f *fake, cfg callbacks.HandlerConfig) (http.Handler, error) {
				return callbacks.NewRestoreHandler(f, cfg)
			},
			call: func(ctx context.Context, hc connect.HTTPClient, baseURL, token string) error {
				c := threadsconnect.NewCommandLogClient(hc, baseURL)
				_, err := c.ListCommandsSince(ctx, requestWithBearer(connect.NewRequest(&threadsv1.ListCommandsSinceRequest{}), token))
				return err
			},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := &fake{}
			handler, err := tc.build(f, callbacks.HandlerConfig{Verifier: verifier, Audience: testAudience})
			if err != nil {
				t.Fatalf("build handler: %v", err)
			}
			srv := httptest.NewServer(handler)
			t.Cleanup(srv.Close)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			err = tc.call(ctx, srv.Client(), srv.URL, badToken)
			if got := connect.CodeOf(err); got != connect.CodeUnauthenticated {
				t.Fatalf("bad call token: code = %v, err = %v; want unauthenticated", got, err)
			}
			if n := f.calls.Load(); n != 0 {
				t.Fatalf("implementation was called %d times on a bad token", n)
			}
		})
	}
}

func TestCallbackJWKSRefetchOnUnknownKid(t *testing.T) {
	t.Parallel()

	key1 := newTestKey(t, "kid-1")
	key2 := newTestKey(t, "kid-2")
	key3 := newTestKey(t, "kid-3")
	ks := newKeySource(t, key1)
	now := testNow
	verifier := newTestVerifier(t, ks.url(), func() time.Time { return now })

	f := &fake{}
	handler, err := callbacks.NewSkillsHandler(f, callbacks.HandlerConfig{Verifier: verifier, Audience: testAudience})
	if err != nil {
		t.Fatalf("NewSkillsHandler: %v", err)
	}
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	call := func(key testKey, scope string) error {
		t.Helper()
		token := signEdToken(t, key, "runtime-call+jwt",
			callClaims(now, testAudience, scope, "runtime", map[string]any{"jti": "jti-" + key.kid}))
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		c := skillsconnect.NewSkillDeliveryClient(srv.Client(), srv.URL)
		_, err := c.SearchSkills(ctx, requestWithBearer(connect.NewRequest(&skillsv1.SearchSkillsRequest{Query: "x"}), token))
		return err
	}

	// A valid token with the cached kid fetches the key set once.
	if err := call(key1, "skills.search"); err != nil {
		t.Fatalf("valid token: %v", err)
	}
	if got := ks.hits.Load(); got != 1 {
		t.Fatalf("JWKS fetches after valid call = %d, want 1", got)
	}
	if got := f.calls.Load(); got != 1 {
		t.Fatalf("implementation calls = %d, want 1", got)
	}

	// An unknown kid refetches once and picks up the rotated key.
	ks.setKeys(key2)
	if err := call(key2, "skills.search"); err != nil {
		t.Fatalf("rotated key token: %v", err)
	}
	if got := ks.hits.Load(); got != 2 {
		t.Fatalf("JWKS fetches after unknown kid = %d, want 2", got)
	}
	if got := f.calls.Load(); got != 2 {
		t.Fatalf("implementation calls = %d, want 2", got)
	}

	// Another unknown kid within a minute must not refetch.
	if err := call(key3, "skills.search"); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("unknown kid err = %v, want unauthenticated", err)
	}
	if got := ks.hits.Load(); got != 2 {
		t.Fatalf("JWKS fetches within a minute = %d, want 2", got)
	}

	// After a minute one refetch is allowed again, and again only once.
	now = now.Add(61 * time.Second)
	if err := call(key3, "skills.search"); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("unknown kid after minute err = %v, want unauthenticated", err)
	}
	if got := ks.hits.Load(); got != 3 {
		t.Fatalf("JWKS fetches after a minute = %d, want 3", got)
	}
	if err := call(key3, "skills.search"); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("second unknown kid after refetch err = %v, want unauthenticated", err)
	}
	if got := ks.hits.Load(); got != 3 {
		t.Fatalf("JWKS fetches after a second unknown kid = %d, want 3", got)
	}
}
