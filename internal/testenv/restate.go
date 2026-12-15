package testenv

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	restate "github.com/restatedev/sdk-go"
	"github.com/restatedev/sdk-go/server"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/laenenai/agent-runtime/internal/restatex"
)

// restateImage is pinned to the version deploy/dev/compose.yaml runs, so a
// passing test and the manual stack disagree about nothing.
const restateImage = "restatedev/restate:1.5.2"

// restateStartAttempts bounds how often RestateEndpoint retries a container
// start that failed for an infrastructure reason.
const restateStartAttempts = 3

// RestateEndpoint serves defs from this process and returns an ingress client
// for a Restate container registered against it.
//
// The container needs to reach the service endpoint, not the test's NATS
// server: only the service process talks to NATS. The endpoint is exposed to
// the container through testcontainers' host-port forwarding, and registered
// with force so a reused container never keeps a stale definition.
//
// It skips under -short and when no Docker provider is available.
func RestateEndpoint(t *testing.T, defs ...restate.ServiceDefinition) restatex.Ingress {
	t.Helper()
	if testing.Short() {
		t.Skip("testenv: Restate endpoint needs a container")
	}
	testcontainers.SkipIfProviderIsNotHealthy(t)

	srv := server.NewRestate()
	for _, def := range defs {
		srv = srv.Bind(def)
	}
	handler, err := srv.Handler()
	if err != nil {
		t.Fatalf("testenv: build Restate handler: %v", err)
	}
	svc := httptest.NewServer(handler)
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

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	// Starting Restate with host port access also starts testcontainers' sshd
	// helper. Under a loaded Docker daemon (parallel container tests, image
	// builds) that helper's readiness check can time out even though nothing
	// is wrong, which made the merge gate fail at random. Retry the whole
	// start a bounded number of times, removing any half-started container.
	var ctr testcontainers.Container
	for attempt := 1; attempt <= restateStartAttempts; attempt++ {
		ctr, err = testcontainers.Run(ctx, restateImage,
			testcontainers.WithExposedPorts("8080/tcp", "9070/tcp"),
			testcontainers.WithHostPortAccess(port),
			testcontainers.WithWaitStrategy(
				wait.ForHTTP("/health").WithPort("9070/tcp").WithStartupTimeout(60*time.Second),
			),
		)
		if err == nil {
			break
		}
		_ = testcontainers.TerminateContainer(ctr) // nil-safe; removes a half-started container
		t.Logf("testenv: start Restate (attempt %d/%d): %v", attempt, restateStartAttempts, err)
	}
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
	if err := register(ctx, "http://"+net.JoinHostPort(host, adminPort.Port()), uri); err != nil {
		t.Fatalf("testenv: register deployment: %v", err)
	}

	return restatex.Ingress{BaseURL: "http://" + net.JoinHostPort(host, ingressPort.Port())}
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

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, adminBase+"/deployments", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("call admin API: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("admin API returned %d: %s", resp.StatusCode, b)
	}
	return nil
}
