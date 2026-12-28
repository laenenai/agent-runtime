package delivery_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/laenenai/agent-runtime/apphost/apphosttest"
	"github.com/laenenai/agent-runtime/apphost/blob/memblob"
	"github.com/laenenai/agent-runtime/apphost/config"
	"github.com/laenenai/agent-runtime/apphost/delivery"
	"github.com/laenenai/agent-runtime/apphost/ratelimit"
	"github.com/laenenai/agent-runtime/apphost/store/memstore"
	"github.com/laenenai/agent-runtime/apphost/vhost"
	skillsv1 "github.com/laenenai/agent-runtime/sdk/go/gen/app/skills/v1"
	skillsconnect "github.com/laenenai/agent-runtime/sdk/go/gen/app/skills/v1/v1connect"
	appv1 "github.com/laenenai/agent-runtime/sdk/go/gen/app/v1"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

type rpcEnvironment struct {
	runtime *apphosttest.Runtime
	rogue   *apphosttest.Runtime
	app     config.App
	limiter *ratelimit.Limiter
	store   *memstore.Store
	client  skillsconnect.SkillDeliveryClient
}

func newRPCEnvironment(t *testing.T, limits map[ratelimit.Scope]ratelimit.Limits, maxKeys int) *rpcEnvironment {
	t.Helper()
	runtime := apphosttest.NewRuntime(t, "agent-runtime:test-eu-1")
	rogue := apphosttest.NewRuntime(t, "agent-runtime:rogue-eu-1")
	now := func() time.Time { return testNow }
	runtime.Now, rogue.Now = now, now
	app := deliveryTestApp(t, runtime)
	st := memstore.New()
	limiter := ratelimit.NewBounded(limits, now, maxKeys)
	key, err := delivery.NewPageTokenKey(bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	service := delivery.NewService(delivery.Deps{
		Store: st, Pages: delivery.NewPageTokens(key, now), Limiter: limiter,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: now,
	})
	router, err := vhost.NewRouter([]config.App{app}, vhost.Deps{
		Store: st, Blobs: memblob.New(), Limiter: limiter, Now: now,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), JWKSClient: runtime.HTTPClient(),
	}, service.RPCHandler, func(*vhost.Host) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) })
	})
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	httpClient := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		clone := request.Clone(request.Context())
		clone.TLS = &tls.ConnectionState{ServerName: app.Host}
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, clone)
		return recorder.Result(), nil
	})}
	return &rpcEnvironment{
		runtime: runtime, rogue: rogue, app: app, limiter: limiter, store: st,
		client: skillsconnect.NewSkillDeliveryClient(httpClient, "https://"+app.Host),
	}
}

func deliveryTestApp(t *testing.T, runtime *apphosttest.Runtime) config.App {
	t.Helper()
	const host = "a.apphost.example.eu"
	certPEM, keyPEM, _ := apphosttest.NewCert(t, host)
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return config.App{
		Name: "appa", Issuer: string(testIssuer), Host: host, SkillsAudience: "appa-skills",
		TLSCertFile: certFile, TLSKeyFile: keyFile,
		Runtimes: []config.Runtime{{DeploymentID: runtime.DeploymentID, JWKSURL: runtime.JWKSURL()}},
	}
}

func suggestedRPC(ctx context.Context, environment *rpcEnvironment, token string) error {
	request := connect.NewRequest(&skillsv1.GetSuggestedSkillsRequest{RunState: validRunState()})
	if token != "" {
		request.Header().Set("Authorization", "Bearer "+token)
	}
	_, err := environment.client.GetSuggestedSkills(ctx, request)
	return err
}

func TestRateLimitedCarriesDomainError(t *testing.T) {
	limits := map[ratelimit.Scope]ratelimit.Limits{
		ratelimit.ScopeStatus: {PerRun: 1, PerThread: 60, PerTenant: 1500, PerRuntime: 6000},
		ratelimit.ScopeSearch: {PerRun: 15, PerThread: 30, PerTenant: 300, PerRuntime: 1200},
	}
	environment := newRPCEnvironment(t, limits, 64)
	token := environment.runtime.Mint(t, environment.app, string(ratelimit.ScopeStatus), nil)
	if err := suggestedRPC(context.Background(), environment, token); err != nil {
		t.Fatalf("first call: %v", err)
	}
	err := suggestedRPC(context.Background(), environment, token)
	connectErr := requireConnectCode(t, err, connect.CodeResourceExhausted)
	if got := connectErr.Meta().Get("Retry-After"); got == "" {
		t.Fatal("rate-limited response has no Retry-After header")
	} else if seconds, err := strconv.Atoi(got); err != nil || seconds < 1 {
		t.Fatalf("Retry-After = %q; want positive seconds", got)
	}
	foundDomainError := false
	for _, detail := range connectErr.Details() {
		value, err := detail.Value()
		if err != nil {
			continue
		}
		if domainErr, ok := value.(*appv1.DomainError); ok && domainErr.Code == "rate_limited" {
			foundDomainError = true
		}
	}
	if !foundDomainError {
		t.Fatal("rate-limited error has no DomainError{code: rate_limited} detail")
	}
	audits, err := environment.store.DeliveryAudits(context.Background(), testIssuer)
	if err != nil || len(audits) != 2 {
		t.Fatalf("delivery audits = %v, %v; want success and rate_limited rows", audits, err)
	}
	if audits[0].Outcome != "ok" || audits[1].Outcome != "rate_limited" {
		t.Fatalf("audit outcomes = %q, %q; want ok and rate_limited", audits[0].Outcome, audits[1].Outcome)
	}
	for _, audit := range audits {
		if audit.Deployment != "" || audit.Tenant != "" || audit.Sub != "" || audit.Thread != "" ||
			audit.MJTI != "" || audit.JTI != "" || audit.Scope != "" {
			t.Fatalf("rate-limit audit contains a claim-derived field: %+v", audit)
		}
	}
}

func TestUnauthenticatedCreatesNoLimiterKeys(t *testing.T) {
	limits := map[ratelimit.Scope]ratelimit.Limits{
		ratelimit.ScopeStatus: {PerRun: 2, PerThread: 2, PerTenant: 2, PerRuntime: 2},
		ratelimit.ScopeSearch: {PerRun: 2, PerThread: 2, PerTenant: 2, PerRuntime: 2},
	}
	environment := newRPCEnvironment(t, limits, 4)

	foreignClaims := func(claims map[string]any) {
		claims["iss"] = environment.runtime.DeploymentID
		claims["tenant"] = "org_foreign"
		claims["thread"] = "thr_foreign"
		claims["mjti"] = "msg_foreign"
	}
	untrusted := environment.rogue.Mint(t, environment.app, string(ratelimit.ScopeStatus), foreignClaims)
	header, validLookingClaims := environment.runtime.TokenParts(t, environment.app, string(ratelimit.ScopeStatus), nil)
	badSignature := environment.rogue.Sign(t, header, validLookingClaims)
	refusals := []struct {
		name  string
		token string
	}{
		{name: "absent"},
		{name: "malformed", token: "not-a-jwt"},
		{name: "untrusted key with foreign buckets", token: untrusted},
		{name: "bad signature over valid-looking claims", token: badSignature},
	}
	for _, refusal := range refusals {
		t.Run(refusal.name, func(t *testing.T) {
			err := suggestedRPC(context.Background(), environment, refusal.token)
			_ = requireConnectCode(t, err, connect.CodeUnauthenticated)
			if got := environment.limiter.RefusedAtCap(); got != 0 {
				t.Fatalf("RefusedAtCap = %d after unauthenticated call; want 0", got)
			}
		})
	}

	valid := environment.runtime.Mint(t, environment.app, string(ratelimit.ScopeStatus), nil)
	if err := suggestedRPC(context.Background(), environment, valid); err != nil {
		t.Fatalf("valid call was not admitted after unauthenticated calls: %v", err)
	}
	if got := environment.limiter.RefusedAtCap(); got != 0 {
		t.Fatalf("RefusedAtCap = %d after valid call; want 0", got)
	}
}
