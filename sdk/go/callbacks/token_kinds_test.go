package callbacks_test

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/laenenai/agent-runtime/sdk/go/callbacks"
	"github.com/laenenai/agent-runtime/sdk/go/core"
	connectionsv1 "github.com/laenenai/agent-runtime/sdk/go/gen/app/connections/v1"
	connectionsconnect "github.com/laenenai/agent-runtime/sdk/go/gen/app/connections/v1/v1connect"
	filesv1 "github.com/laenenai/agent-runtime/sdk/go/gen/app/files/v1"
	filesconnect "github.com/laenenai/agent-runtime/sdk/go/gen/app/files/v1/v1connect"
	memoryv1 "github.com/laenenai/agent-runtime/sdk/go/gen/app/memory/v1"
	memoryconnect "github.com/laenenai/agent-runtime/sdk/go/gen/app/memory/v1/v1connect"
	threadsv1 "github.com/laenenai/agent-runtime/sdk/go/gen/app/threads/v1"
	threadsconnect "github.com/laenenai/agent-runtime/sdk/go/gen/app/threads/v1/v1connect"
)

func TestCallbackAcceptsRunlessAndToolTokens(t *testing.T) {
	t.Parallel()

	key := newTestKey(t, "kid-1")
	ks := newKeySource(t, key)
	now := testNow
	verifier := newTestVerifier(t, ks.url(), func() time.Time { return now })
	cfg := callbacks.HandlerConfig{Verifier: verifier, Audience: testAudience}

	baseClaims := func(scope string) map[string]any {
		return map[string]any{
			"iss":    testDeployment,
			"aud":    testAudience,
			"app":    core.AppKey(testIssuer),
			"tenant": testTenant,
			"act":    map[string]any{"kind": "runtime", "name": "agent-runtime", "hash": ""},
			"scope":  scope,
			"jti":    "jti-1",
			"iat":    now.Unix(),
			"exp":    now.Unix() + 60,
		}
	}

	t.Run("job call token", func(t *testing.T) {
		t.Parallel()
		f := &fake{}
		handler, err := callbacks.NewJobsHandler(f, cfg)
		if err != nil {
			t.Fatalf("NewJobsHandler: %v", err)
		}
		srv := httptest.NewServer(handler)
		t.Cleanup(srv.Close)
		claims := baseClaims("jobs.report")
		claims["job"] = "job_1"
		token := signEdToken(t, key, "runtime-job-call+jwt", claims)
		c := filesconnect.NewJobReportsClient(srv.Client(), srv.URL)
		_, err = c.ReportJobResult(context.Background(), requestWithBearer(connect.NewRequest(&filesv1.ReportJobResultRequest{JobId: "job_1"}), token))
		if err != nil {
			t.Fatalf("ReportJobResult: %v", err)
		}
		got, ok := f.claims()
		if !ok || got.Job != "job_1" || got.Tenant != testTenant || got.Scope != "jobs.report" {
			t.Fatalf("claims = %+v, ok=%v; want job_1 tenant and jobs.report", got, ok)
		}
	})

	t.Run("connect call token", func(t *testing.T) {
		t.Parallel()
		f := &fake{}
		handler, err := callbacks.NewConnectionsHandler(f, cfg)
		if err != nil {
			t.Fatalf("NewConnectionsHandler: %v", err)
		}
		srv := httptest.NewServer(handler)
		t.Cleanup(srv.Close)
		claims := baseClaims("connect.report")
		claims["intent"] = "intent_1"
		token := signEdToken(t, key, "runtime-connect-call+jwt", claims)
		c := connectionsconnect.NewConnectReportsClient(srv.Client(), srv.URL)
		_, err = c.ReportConnectCompleted(context.Background(), requestWithBearer(connect.NewRequest(&connectionsv1.ReportConnectCompletedRequest{}), token))
		if err != nil {
			t.Fatalf("ReportConnectCompleted: %v", err)
		}
		got, ok := f.claims()
		if !ok || got.Intent != "intent_1" || got.Tenant != testTenant || got.Scope != "connect.report" {
			t.Fatalf("claims = %+v, ok=%v; want intent_1 tenant and connect.report", got, ok)
		}
	})

	t.Run("sync call token for connections", func(t *testing.T) {
		t.Parallel()
		f := &fake{}
		handler, err := callbacks.NewConnectionsHandler(f, cfg)
		if err != nil {
			t.Fatalf("NewConnectionsHandler: %v", err)
		}
		srv := httptest.NewServer(handler)
		t.Cleanup(srv.Close)
		syncClaims := baseClaims("connections.report")
		delete(syncClaims, "tenant")
		token := signEdToken(t, key, "runtime-sync-call+jwt", syncClaims)
		c := connectionsconnect.NewConnectReportsClient(srv.Client(), srv.URL)
		_, err = c.ReportSecretOutdated(context.Background(), requestWithBearer(connect.NewRequest(&connectionsv1.ReportSecretOutdatedRequest{}), token))
		if err != nil {
			t.Fatalf("ReportSecretOutdated: %v", err)
		}
	})

	t.Run("sync call token for restore", func(t *testing.T) {
		t.Parallel()
		f := &fake{}
		handler, err := callbacks.NewRestoreHandler(f, cfg)
		if err != nil {
			t.Fatalf("NewRestoreHandler: %v", err)
		}
		srv := httptest.NewServer(handler)
		t.Cleanup(srv.Close)
		syncClaims := baseClaims("commands.sync")
		delete(syncClaims, "tenant")
		token := signEdToken(t, key, "runtime-sync-call+jwt", syncClaims)
		c := threadsconnect.NewCommandLogClient(srv.Client(), srv.URL)
		_, err = c.ListCommandsSince(context.Background(), requestWithBearer(connect.NewRequest(&threadsv1.ListCommandsSinceRequest{}), token))
		if err != nil {
			t.Fatalf("ListCommandsSince: %v", err)
		}
	})

	t.Run("tool actor for memory", func(t *testing.T) {
		t.Parallel()
		f := &fake{}
		handler, err := callbacks.NewMemoryHandler(f, f, cfg)
		if err != nil {
			t.Fatalf("NewMemoryHandler: %v", err)
		}
		srv := httptest.NewServer(handler)
		t.Cleanup(srv.Close)
		claims := callClaims(now, testAudience, "memory.search", "tool", map[string]any{
			"act": map[string]any{"kind": "tool", "name": "builtin/notes", "hash": ""},
		})
		token := signEdToken(t, key, "runtime-call+jwt", claims)
		c := memoryconnect.NewMemoryToolsClient(srv.Client(), srv.URL)
		_, err = c.SearchMemory(context.Background(), requestWithBearer(connect.NewRequest(&memoryv1.SearchMemoryRequest{Query: "x"}), token))
		if err != nil {
			t.Fatalf("SearchMemory: %v", err)
		}
		got, ok := f.claims()
		if !ok || got.Act.Kind != "tool" || got.Act.Name != "builtin/notes" {
			t.Fatalf("claims = %+v, ok=%v; want tool actor", got, ok)
		}
	})
}
