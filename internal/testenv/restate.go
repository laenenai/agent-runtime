package testenv

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	restate "github.com/restatedev/sdk-go"
	"github.com/restatedev/sdk-go/server"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/laenenai/agent-runtime/internal/callerauth"
	"github.com/laenenai/agent-runtime/internal/callerauth/callerauthtest"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/telemetry"
)

// restateImage is pinned to the version deploy/dev/compose.yaml runs, so a
// passing test and the manual stack disagree about nothing.
const restateImage = "restatedev/restate:1.8.1"

const (
	// restateStartAttempts bounds how often RestateEndpoint retries a container
	// start that failed for an infrastructure reason.
	restateStartAttempts = 3

	// restateRegisterAttempts bounds discovery retries while a freshly created
	// SSH tunnel starts passing valid HTTP responses.
	restateRegisterAttempts = 3
	restateRegisterBackoff  = 100 * time.Millisecond
)

// restateAdmins maps an ingress base URL to the admin base URL of the same
// container, so a test can read application state through the admin query API.
var restateAdmins sync.Map

// restateStartAttemptTimeout is one start attempt's complete budget. It is a
// variable so a unit test can expire a real attempt without a four-minute wait.
var restateStartAttemptTimeout = 4 * time.Minute

// restateRun starts one Restate container and its host-port forwarding sidecar.
// Tests replace it to exercise the retry lifecycle without a Docker daemon.
var restateRun = func(ctx context.Context, port int) (testcontainers.Container, error) {
	return testcontainers.Run(ctx, restateImage,
		testcontainers.WithExposedPorts("8080/tcp", "9070/tcp"),
		testcontainers.WithHostPortAccess(port),
		testcontainers.WithWaitStrategy(
			wait.ForHTTP("/health").WithPort("9070/tcp").WithStartupTimeout(60*time.Second),
		),
	)
}

// startRestate gives every start attempt its own deadline. Reusing a failed
// attempt's context makes the remaining attempts fail with the old deadline
// instead of giving Docker a fresh chance on a loaded host.
func startRestate(t *testing.T, port int) (testcontainers.Container, error) {
	t.Helper()
	var ctr testcontainers.Container
	var err error
	for attempt := 1; attempt <= restateStartAttempts; attempt++ {
		attemptCtx, cancel := context.WithTimeout(context.Background(), restateStartAttemptTimeout)
		ctr, err = restateRun(attemptCtx, port)
		cancel()
		if err == nil {
			return ctr, nil
		}
		_ = testcontainers.TerminateContainer(ctr) // nil-safe; removes a half-started container
		t.Logf("testenv: start Restate (attempt %d/%d): %v", attempt, restateStartAttempts, err)
	}
	return nil, err
}

// RestateEndpoint serves defs from this process and returns an ingress client
// for a Restate container registered against it.
//
// The container needs to reach the service endpoint, not the test's NATS
// server: only the service process talks to NATS. The endpoint is exposed to
// the container through testcontainers' host-port forwarding, and registered
// with force so a reused container never keeps a stale definition.
//
// The endpoint also serves the test relay (TestRelay), so a test reaches an ingress-private handler
// from a Restate context (RelayCall, RelaySend) instead of the ingress.
//
// It skips under -short and when no Docker provider is available.
func RestateEndpoint(t *testing.T, defs ...restate.ServiceDefinition) restatex.Ingress {
	t.Helper()
	if testing.Short() {
		t.Skip("testenv: Restate endpoint needs a container")
	}
	testcontainers.SkipIfProviderIsNotHealthy(t)

	// The SDK logs through the same invocation-id filter as cmd/runtime, so
	// shared test logs carry no invocation id above DEBUG (R3 Task 16h).
	srv := server.NewRestate().WithLogger(restatex.InvocationIDAtDebug(slog.Default().Handler()), true).Bind(relayDefinition())
	for _, def := range defs {
		srv = srv.Bind(def)
	}
	handler, err := srv.Handler()
	if err != nil {
		t.Fatalf("testenv: build Restate handler: %v", err)
	}
	// Served like cmd/runtime: every request gets a log scope.
	svc := httptest.NewServer(telemetry.LogScopeHandler(handler))
	t.Cleanup(svc.Close)

	u, err := url.Parse(svc.URL)
	if err != nil {
		t.Fatalf("testenv: parse service URL: %v", err)
	}
	_, portStr, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatalf("testenv: service port: %v", err)
	}
	var port int
	if _, err := fmt.Sscanf(portStr, "%d", &port); err != nil {
		t.Fatalf("testenv: service port %q: %v", portStr, err)
	}

	// Starting Restate with host port access also starts testcontainers' sshd
	// helper. Under a loaded Docker daemon (parallel container tests, image
	// builds) that helper's readiness check can time out even though nothing
	// is wrong, which made the merge gate fail at random. Retry the whole
	// start a bounded number of times, removing any half-started container.
	ctr, err := startRestate(t, port)
	if err != nil {
		t.Fatalf("testenv: start Restate: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, stop := context.WithTimeout(context.Background(), 60*time.Second)
		defer stop()
		if err := ctr.Terminate(stopCtx); err != nil {
			t.Errorf("testenv: stop Restate: %v", err)
		}
	})

	// Host/port discovery and registration get their own budget after all start
	// attempts; a failed start cannot consume the setup deadline too.
	ctx, cancel := context.WithTimeout(context.Background(), restateStartAttemptTimeout)
	defer cancel()
	host, err := ctr.Host(ctx)
	if err != nil {
		t.Fatalf("testenv: Restate host: %v", err)
	}
	adminPort, err := ctr.MappedPort(ctx, "9070/tcp")
	if err != nil {
		t.Fatalf("testenv: Restate admin port: %v", err)
	}
	ingressPort, err := ctr.MappedPort(ctx, "8080/tcp")
	if err != nil {
		t.Fatalf("testenv: Restate ingress port: %v", err)
	}

	uri := "http://host.testcontainers.internal:" + portStr
	adminBase := "http://" + net.JoinHostPort(host, adminPort.Port())
	if err := register(ctx, adminBase, uri); err != nil {
		t.Fatalf("testenv: register deployment: %v", err)
	}

	ingressBase := "http://" + net.JoinHostPort(host, ingressPort.Port())
	restateAdmins.Store(ingressBase, adminBase)
	// The test ingress signs its handler calls as apigw (callerauthtest), as
	// the gateway does in production; a test that needs an unsigned caller
	// clears Caller on a copy.
	return restatex.Ingress{BaseURL: ingressBase, Caller: callerauthtest.Signer(callerauth.RoleAPIGW)}
}

// RestateQuery runs one SQL introspection query against the Restate container
// RestateEndpoint started for ing and returns its rows. It is how a test reads
// application state (the admin /query API) without calling a service handler.
func RestateQuery(t *testing.T, ing restatex.Ingress, query string) []map[string]any {
	t.Helper()
	adminBase, ok := restateAdmins.Load(ing.BaseURL)
	if !ok {
		t.Fatalf("testenv: no Restate admin endpoint for ingress %s", ing.BaseURL)
	}
	payload, err := json.Marshal(struct {
		Query string `json:"query"`
	}{Query: query})
	if err != nil {
		t.Fatalf("testenv: encode query: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// A query right after the server started can fail with a 5xx while a
	// partition is still being placed ("node lookup for partition N
	// failed"); it is retried for a few seconds.
	var res *http.Response
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, adminBase.(string)+"/query", bytes.NewReader(payload))
		if err != nil {
			t.Fatalf("testenv: build query: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		res, err = http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("testenv: query Restate: %v", err)
		}
		if res.StatusCode < 500 || attempt >= 20 {
			break
		}
		_ = res.Body.Close()
		time.Sleep(500 * time.Millisecond)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(res.Body, 4<<10))
		t.Fatalf("testenv: query Restate returned %d: %s", res.StatusCode, body)
	}
	var out struct {
		Rows []map[string]any `json:"rows"`
	}
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		t.Fatalf("testenv: decode query result: %v", err)
	}
	return out.Rows
}

// register tells the admin API to discover the service endpoint. use_http_11
// is required because the test endpoint is a plain HTTP/1.1 server, and force
// makes re-registration idempotent.
func register(ctx context.Context, adminBase, uri string) error {
	body, err := json.Marshal(struct {
		URI       string `json:"uri"`
		Force     bool   `json:"force"`
		UseHTTP11 bool   `json:"use_http_11"`
	}{URI: uri, Force: true, UseHTTP11: true})
	if err != nil {
		return fmt.Errorf("encode request: %w", err)
	}

	for attempt := 1; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, adminBase+"/deployments", bytes.NewReader(body))
		if err != nil {
			return fmt.Errorf("build request: %w", err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return fmt.Errorf("call admin API: %w", err)
		}
		if resp.StatusCode >= 200 && resp.StatusCode <= 299 {
			_ = resp.Body.Close()
			return nil
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		adminErr := fmt.Errorf("admin API returned %d: %s", resp.StatusCode, b)
		if !bytes.Contains(b, []byte("[META0003]")) || attempt >= restateRegisterAttempts {
			return adminErr
		}

		// Restate's discovery request is the first HTTP round trip through the
		// new SSH tunnel. A bounded retry probes that same path again instead of
		// treating the tunnel's first invalid response as a permanent deployment
		// error. No other admin failure is retried.
		timer := time.NewTimer(time.Duration(attempt) * restateRegisterBackoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return errors.Join(adminErr, fmt.Errorf("wait to retry registration: %w", ctx.Err()))
		case <-timer.C:
		}
	}
}

// RestateAdminURL returns the admin API base URL of the Restate container
// RestateEndpoint started for ing, for a test that puts its own client (the
// restate-query-proxy) in front of it.
func RestateAdminURL(t *testing.T, ing restatex.Ingress) string {
	t.Helper()
	adminBase, ok := restateAdmins.Load(ing.BaseURL)
	if !ok {
		t.Fatalf("testenv: no Restate admin endpoint for ingress %s", ing.BaseURL)
	}
	return adminBase.(string)
}

// RestateAdminGet reads one admin API path (for example "/services/Run") from
// the Restate container RestateEndpoint started for ing and returns the body.
func RestateAdminGet(t *testing.T, ing restatex.Ingress, path string) []byte {
	t.Helper()
	adminBase, ok := restateAdmins.Load(ing.BaseURL)
	if !ok {
		t.Fatalf("testenv: no Restate admin endpoint for ingress %s", ing.BaseURL)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, adminBase.(string)+path, nil)
	if err != nil {
		t.Fatalf("testenv: build admin request: %v", err)
	}
	req.Header.Set("Accept", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("testenv: admin GET %s: %v", path, err)
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("testenv: admin GET %s = %d, %v: %s", path, res.StatusCode, err, body)
	}
	return body
}
