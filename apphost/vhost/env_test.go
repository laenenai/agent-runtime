package vhost_test

import (
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/apphost/apphosttest"
	"github.com/laenenai/agent-runtime/apphost/blob/memblob"
	"github.com/laenenai/agent-runtime/apphost/config"
	"github.com/laenenai/agent-runtime/apphost/ratelimit"
	"github.com/laenenai/agent-runtime/apphost/store/memstore"
	"github.com/laenenai/agent-runtime/apphost/vhost"
	skillsconnect "github.com/laenenai/agent-runtime/sdk/go/gen/app/skills/v1/v1connect"
)

const (
	hostA        = "a.apphost.example.eu"
	hostB        = "b.apphost.example.eu"
	issuerA      = "https://" + hostA
	issuerB      = "https://" + hostB
	deploymentID = "agent-runtime:test-eu-1"
)

var testStart = time.Unix(1_700_000_000, 0).UTC()

var (
	statusPath = skillsconnect.SkillDeliveryGetStatusProcedure
	searchPath = skillsconnect.SkillDeliverySearchSkillsProcedure
)

// stub is the test's stand-in for the delivery handlers: it authenticates
// with its route's scope, rate-limits, attaches the verified call to the
// context, records what reached it and answers 200.
type stub struct {
	mu       sync.Mutex
	calls    int
	lastCall vhost.Call
}

func (s *stub) record(call vhost.Call) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	s.lastCall = call
}

func (s *stub) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

func (s *stub) last() vhost.Call {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastCall
}

// handler returns the factory NewRouter expects. scopeOf picks the scope the
// real handlers would verify for each route.
func (s *stub) handler(limiter *ratelimit.Limiter, scopeOf func(path string) ratelimit.Scope) func(*vhost.Host) http.Handler {
	return func(h *vhost.Host) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			scope := scopeOf(r.URL.Path)
			claims, err := h.Authenticate(r.Context(), r.Header.Get("Authorization"), scope)
			if err != nil {
				vhost.WriteJSONError(w, http.StatusUnauthorized, "unauthenticated")
				return
			}
			ok, retry := limiter.Allow(scope, ratelimit.Key{
				App: h.App.Name, Deployment: claims.Issuer, Tenant: claims.Tenant,
				Thread: claims.Thread, MJTI: claims.MJTI,
			})
			if !ok {
				w.Header().Set("Retry-After", strconv.FormatInt(int64(math.Ceil(retry.Seconds())), 10))
				vhost.WriteJSONError(w, http.StatusTooManyRequests, "rate_limited")
				return
			}
			id, _ := vhost.RequestIDFromContext(r.Context())
			call := vhost.Call{Host: h, Claims: claims, RequestID: id}
			verified, ok := vhost.CallFromContext(vhost.WithCall(r.Context(), call))
			if !ok {
				vhost.WriteJSONError(w, http.StatusInternalServerError, "internal")
				return
			}
			s.record(verified)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("{}"))
		})
	}
}

// rpcScopeOf picks the scope each SkillDelivery procedure verifies.
func rpcScopeOf(path string) ratelimit.Scope {
	switch path {
	case searchPath:
		return ratelimit.ScopeSearch
	default:
		return ratelimit.ScopeStatus
	}
}

// bundleScopeOf fixes the bundle route's scope.
func bundleScopeOf(string) ratelimit.Scope { return ratelimit.ScopeFetch }

// testEnv is one app listener with two hosted apps, their shared runtime
// deployment, a rogue deployment no app pins, and recording stubs.
type testEnv struct {
	apps    []config.App
	runtime *apphosttest.Runtime
	rogue   *apphosttest.Runtime
	limiter *ratelimit.Limiter
	router  *vhost.Router
	rpc     *stub
	bundle  *stub
	now     func() time.Time
	advance func(time.Duration)
}

// testApp writes a fresh certificate for host and returns the configured app.
func testApp(t *testing.T, name, issuer, audience string, runtime *apphosttest.Runtime) config.App {
	t.Helper()
	host := strings.TrimPrefix(issuer, "https://")
	certPEM, keyPEM, _ := apphosttest.NewCert(t, host)
	dir := t.TempDir()
	certFile := filepath.Join(dir, "tls.crt")
	keyFile := filepath.Join(dir, "tls.key")
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatalf("write test certificate: %v", err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatalf("write test key: %v", err)
	}
	return config.App{
		Name: name, Issuer: issuer, Host: host,
		TLSCertFile: certFile, TLSKeyFile: keyFile,
		SkillsAudience: audience,
		Runtimes:       []config.Runtime{{DeploymentID: runtime.DeploymentID, JWKSURL: runtime.JWKSURL()}},
	}
}

// newEnv builds the router over apps, all of them pinning runtime, with a
// fixed clock shared by the minter, the verifier and the limiter.
func newEnv(t *testing.T, limits map[ratelimit.Scope]ratelimit.Limits, logger *slog.Logger, apps []config.App, runtime *apphosttest.Runtime) *testEnv {
	t.Helper()
	current := testStart
	now := func() time.Time { return current }
	advance := func(d time.Duration) { current = current.Add(d) }
	runtime.Now = now
	limiter := ratelimit.New(limits, now)
	env := &testEnv{
		apps: apps, runtime: runtime, limiter: limiter, now: now, advance: advance,
		rpc: &stub{}, bundle: &stub{},
	}
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	router, err := vhost.NewRouter(apps, vhost.Deps{
		Store:      memstore.New(),
		Blobs:      memblob.New(),
		Limiter:    limiter,
		Logger:     logger,
		Now:        now,
		JWKSClient: runtime.HTTPClient(),
	}, env.rpc.handler(limiter, rpcScopeOf), env.bundle.handler(limiter, bundleScopeOf))
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	env.router = router
	return env
}

// newTestEnv builds the standard environment: appa and appb, one shared
// runtime deployment, and a rogue one nothing pins.
func newTestEnv(t *testing.T, limits map[ratelimit.Scope]ratelimit.Limits) *testEnv {
	t.Helper()
	runtime := apphosttest.NewRuntime(t, deploymentID)
	apps := []config.App{
		testApp(t, "appa", issuerA, "appa-skills", runtime),
		testApp(t, "appb", issuerB, "appb-skills", runtime),
	}
	env := newEnv(t, limits, nil, apps, runtime)
	env.rogue = apphosttest.NewRuntime(t, "agent-runtime:rogue-eu-9")
	env.rogue.Now = env.now
	return env
}

func (e *testEnv) app(t *testing.T, name string) config.App {
	for _, app := range e.apps {
		if app.Name == name {
			return app
		}
	}
	t.Fatalf("no app named %q in this environment", name)
	return config.App{}
}

// do drives one request through the router: sni selects the app (as the TLS
// handshake would), hostHeader is the request's Host header.
func (e *testEnv) do(method, sni, hostHeader, path, token string) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(context.Background(), method, "http://"+hostHeader+path, nil)
	if sni != "" {
		r.TLS = &tls.ConnectionState{ServerName: sni}
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	recorder := httptest.NewRecorder()
	e.router.ServeHTTP(recorder, r)
	return recorder
}

// mintedStatus returns a valid skills.status token for the named app.
func (e *testEnv) mintedStatus(t *testing.T, app string) string {
	t.Helper()
	return e.runtime.Mint(t, e.app(t, app), "skills.status", nil)
}

func assertBody(t *testing.T, recorder *httptest.ResponseRecorder, want string) {
	t.Helper()
	if got := recorder.Body.String(); got != want {
		t.Fatalf("body = %q; want %q", got, want)
	}
}
