package appauth_test

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	natsserver "github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// TestRegistryChangeReachesNodesWithin5s proves a change applied to the issuer
// registry in NATS KV reaches two independent watching nodes within the 5 s
// propagation bound.
func TestRegistryChangeReachesNodesWithin5s(t *testing.T) {
	t.Parallel()

	_, js := testenv.NATS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	oldEndpoint := appauth.Endpoint{URL: "https://app.example/old", Audience: "app-old"}
	v1 := writeRegistryFile(t, registryConfig{
		DeploymentID: deploymentID,
		Issuers: []issuerConfig{{
			Iss:          issuerID,
			JWKSURL:      "https://app.example/jwks.json",
			Dev:          true,
			Capabilities: map[appauth.Capability]appauth.Endpoint{appauth.CapContext: oldEndpoint},
		}},
	})
	reg1, err := appauth.LoadIssuers(v1, false)
	if err != nil {
		t.Fatalf("LoadIssuers(v1): %v", err)
	}
	if err := appauth.ApplyIssuers(ctx, js, reg1, false, io.Discard); err != nil {
		t.Fatalf("ApplyIssuers(v1): %v", err)
	}

	watchCtx, stopWatch := context.WithCancel(context.Background())
	t.Cleanup(stopWatch)
	nodeA, err := appauth.LoadIssuersFromKV(watchCtx, js, false)
	if err != nil {
		t.Fatalf("node A: %v", err)
	}
	nodeB, err := appauth.LoadIssuersFromKV(watchCtx, js, false)
	if err != nil {
		t.Fatalf("node B: %v", err)
	}
	for name, node := range map[string]*appauth.Registry{"A": nodeA, "B": nodeB} {
		iss, ok := node.Lookup(issuerID)
		if !ok {
			t.Fatalf("node %s did not load the initial issuer", name)
		}
		if ep, ok := iss.Endpoint(appauth.CapContext); !ok || ep != oldEndpoint {
			t.Fatalf("node %s initial capability = (%+v, %v), want %+v", name, ep, ok, oldEndpoint)
		}
	}

	newEndpoint := appauth.Endpoint{URL: "https://app.example/new", Audience: "app-new"}
	v2 := writeRegistryFile(t, registryConfig{
		DeploymentID: deploymentID,
		Issuers: []issuerConfig{
			{
				Iss:          issuerID,
				JWKSURL:      "https://app.example/jwks.json",
				Dev:          true,
				Capabilities: map[appauth.Capability]appauth.Endpoint{appauth.CapContext: newEndpoint},
			},
			{
				Iss:     "https://second.example",
				JWKSURL: "https://second.example/jwks.json",
				Dev:     true,
			},
		},
	})
	reg2, err := appauth.LoadIssuers(v2, false)
	if err != nil {
		t.Fatalf("LoadIssuers(v2): %v", err)
	}
	started := time.Now()
	if err := appauth.ApplyIssuers(ctx, js, reg2, false, io.Discard); err != nil {
		t.Fatalf("ApplyIssuers(v2): %v", err)
	}

	deadline := 5 * time.Second
	propagated := func() bool {
		return bothNodesSee(nodeA, nodeB, issuerID, newEndpoint) &&
			hasIssuer(nodeA, "https://second.example") &&
			hasIssuer(nodeB, "https://second.example")
	}
	for !propagated() {
		if time.Since(started) > deadline {
			t.Fatalf("change did not reach both nodes within %s", deadline)
		}
		select {
		case <-ctx.Done():
			t.Fatalf("context ended while waiting for propagation: %v", ctx.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}
	if elapsed := time.Since(started); elapsed > deadline {
		t.Fatalf("propagation took %s, want at most %s", elapsed, deadline)
	}
}

func hasIssuer(node *appauth.Registry, iss string) bool {
	_, ok := node.Lookup(iss)
	return ok
}

func bothNodesSee(a, b *appauth.Registry, iss string, want appauth.Endpoint) bool {
	for _, node := range []*appauth.Registry{a, b} {
		issuer, ok := node.Lookup(iss)
		if !ok {
			return false
		}
		ep, ok := issuer.Endpoint(appauth.CapContext)
		if !ok || ep != want {
			return false
		}
	}
	return true
}

// TestVerifyChecksGenerationFirst proves a stale node reads the issuer entry's
// generation from the KV before verifying: it refuses a removed issuer, even
// though its watched cache still lists it, and refuses a token signed by a
// replaced JWKS even though its cache still holds the old keys.
func TestVerifyChecksGenerationFirst(t *testing.T) {
	t.Run("removed issuer", func(t *testing.T) {
		_, js := testenv.NATS(t)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		iss := newTestIssuer(t)
		srv := newJWKS(t, iss.jwks(t))
		initial := writeRegistryFile(t, registryConfig{
			DeploymentID: deploymentID,
			Issuers:      []issuerConfig{{Iss: issuerID, JWKSURL: srv.URL(), Dev: true}},
		})
		reg, err := appauth.LoadIssuers(initial, false)
		if err != nil {
			t.Fatalf("LoadIssuers(initial): %v", err)
		}
		if err := appauth.ApplyIssuers(ctx, js, reg, false, io.Discard); err != nil {
			t.Fatalf("ApplyIssuers(initial): %v", err)
		}

		watchCtx, stopWatch := context.WithCancel(context.Background())
		node, err := appauth.LoadIssuersFromKV(watchCtx, js, false)
		if err != nil {
			t.Fatalf("LoadIssuersFromKV: %v", err)
		}
		now := time.Now().UTC().Truncate(time.Second)
		raw := iss.mint(t, typMessage, iss.kid, claimsFor(issuerID, deploymentID, now, 900*time.Second))
		if _, _, err := node.Verify(ctx, raw, typMessage, 900*time.Second, now); err != nil {
			t.Fatalf("Verify before removal: %v", err)
		}

		// Stop the watcher before the removal so the node's cache stays stale.
		stopWatch()
		removed := writeRegistryFile(t, registryConfig{
			DeploymentID: deploymentID,
			Issuers: []issuerConfig{{
				Iss:     "https://other.example",
				JWKSURL: srv.URL(),
				Dev:     true,
			}},
		})
		next, err := appauth.LoadIssuers(removed, false)
		if err != nil {
			t.Fatalf("LoadIssuers(removed): %v", err)
		}
		if err := appauth.ApplyIssuers(ctx, js, next, true, io.Discard); err != nil {
			t.Fatalf("ApplyIssuers(removal): %v", err)
		}

		_, _, err = node.Verify(ctx, raw, typMessage, 900*time.Second, now)
		if !errors.Is(err, appauth.ErrRemoved) {
			t.Fatalf("Verify after removal = %v, want ErrRemoved", err)
		}
		requireRefused(t, err)
	})

	t.Run("replaced JWKS", func(t *testing.T) {
		_, js := testenv.NATS(t)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		oldKey := newTestIssuer(t)
		newKey := newTestIssuer(t)
		oldJWKS := newJWKS(t, oldKey.jwks(t))
		newJWKSrv := newJWKS(t, newKey.jwks(t))
		initial := writeRegistryFile(t, registryConfig{
			DeploymentID: deploymentID,
			Issuers:      []issuerConfig{{Iss: issuerID, JWKSURL: oldJWKS.URL(), Dev: true}},
		})
		reg, err := appauth.LoadIssuers(initial, false)
		if err != nil {
			t.Fatalf("LoadIssuers(initial): %v", err)
		}
		if err := appauth.ApplyIssuers(ctx, js, reg, false, io.Discard); err != nil {
			t.Fatalf("ApplyIssuers(initial): %v", err)
		}

		watchCtx, stopWatch := context.WithCancel(context.Background())
		node, err := appauth.LoadIssuersFromKV(watchCtx, js, false)
		if err != nil {
			t.Fatalf("LoadIssuersFromKV: %v", err)
		}
		now := time.Now().UTC().Truncate(time.Second)
		oldToken := oldKey.mint(t, typMessage, oldKey.kid, claimsFor(issuerID, deploymentID, now, 900*time.Second))
		if _, _, err := node.Verify(ctx, oldToken, typMessage, 900*time.Second, now); err != nil {
			t.Fatalf("Verify old key before replacement: %v", err)
		}

		// Stop the watcher before the replacement so the node still caches the
		// old JWKS and keys.
		stopWatch()
		replaced := writeRegistryFile(t, registryConfig{
			DeploymentID: deploymentID,
			Issuers:      []issuerConfig{{Iss: issuerID, JWKSURL: newJWKSrv.URL(), Dev: true}},
		})
		next, err := appauth.LoadIssuers(replaced, false)
		if err != nil {
			t.Fatalf("LoadIssuers(replaced): %v", err)
		}
		if err := appauth.ApplyIssuers(ctx, js, next, false, io.Discard); err != nil {
			t.Fatalf("ApplyIssuers(replaced): %v", err)
		}

		if _, _, err := node.Verify(ctx, oldToken, typMessage, 900*time.Second, now); !errors.Is(err, appauth.ErrRefused) {
			t.Fatalf("Verify old key after replacement = %v, want ErrRefused", err)
		}
		newToken := newKey.mint(t, typMessage, newKey.kid, claimsFor(issuerID, deploymentID, now, 900*time.Second))
		if _, _, err := node.Verify(ctx, newToken, typMessage, 900*time.Second, now); err != nil {
			t.Fatalf("Verify new key after replacement: %v", err)
		}
	})
}

func TestRegistryStaleOnKeysOnlyOutage(t *testing.T) {
	dev := testenv.NATSDevConfig(t)
	coreNC := dev.Connect(t, "runtime")
	coreJS, err := jetstream.New(coreNC)
	if err != nil {
		t.Fatal(err)
	}
	keysNC := dev.Connect(t, "runtime-keys")
	keysJS, err := jetstream.New(keysNC)
	if err != nil {
		t.Fatal(err)
	}
	js := natsx.RouteAccounts(coreJS, keysJS)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := natsx.EnsureStreams(ctx, js, 1); err != nil {
		t.Fatalf("ensure streams: %v", err)
	}
	watchCtx, stopWatch := context.WithCancel(context.Background())
	t.Cleanup(stopWatch)
	registry, err := appauth.LoadIssuersFromKV(watchCtx, js, false)
	if err != nil {
		t.Fatalf("LoadIssuersFromKV: %v", err)
	}
	if got := registry.StaleSeconds(); got != 0 {
		t.Fatalf("registry is stale before the outage: %v", got)
	}
	keysNC.Close()
	if !coreNC.IsConnected() {
		t.Fatal("CORE disconnected during the KEYS-only outage")
	}
	deadline := time.Now().Add(10 * time.Second)
	for registry.StaleSeconds() == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if registry.StaleSeconds() == 0 {
		t.Fatal("KEYS-only outage did not start the issuer registry stale clock")
	}
}

// TestVerifyRegistryUnavailableFailsClosed proves a signed object is refused
// with ErrUnavailable when the registry's KV cannot be reached.
func TestVerifyRegistryUnavailableFailsClosed(t *testing.T) {
	_, js, shutdown := startRegistryTestNATS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	iss := newTestIssuer(t)
	srv := newJWKS(t, iss.jwks(t))
	initial := writeRegistryFile(t, registryConfig{
		DeploymentID: deploymentID,
		Issuers:      []issuerConfig{{Iss: issuerID, JWKSURL: srv.URL(), Dev: true}},
	})
	reg, err := appauth.LoadIssuers(initial, false)
	if err != nil {
		t.Fatalf("LoadIssuers: %v", err)
	}
	if err := appauth.ApplyIssuers(ctx, js, reg, false, io.Discard); err != nil {
		t.Fatalf("ApplyIssuers: %v", err)
	}

	watchCtx, stopWatch := context.WithCancel(context.Background())
	t.Cleanup(stopWatch)
	node, err := appauth.LoadIssuersFromKV(watchCtx, js, false)
	if err != nil {
		t.Fatalf("LoadIssuersFromKV: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	raw := iss.mint(t, typMessage, iss.kid, claimsFor(issuerID, deploymentID, now, 900*time.Second))
	if _, _, err := node.Verify(ctx, raw, typMessage, 900*time.Second, now); err != nil {
		t.Fatalf("Verify while reachable: %v", err)
	}

	shutdown()
	_, _, err = node.Verify(ctx, raw, typMessage, 900*time.Second, now)
	if !errors.Is(err, appauth.ErrUnavailable) {
		t.Fatalf("Verify with KV unreachable = %v, want ErrUnavailable", err)
	}
	requireRefused(t, err)
}

// TestEndpointChangeSuspends proves a changed capability endpoint or audience
// suspends the capability for a snapshot instead of removing it: the caller has
// no endpoint to call (so makes no call), while the status remains distinct
// from a removal so held runs and stored credentials are not destroyed.
func TestEndpointChangeSuspends(t *testing.T) {
	t.Parallel()

	oldEP := appauth.Endpoint{URL: "https://app.example/old", Audience: "app-old"}
	snapshot := map[appauth.Capability]appauth.Endpoint{appauth.CapContext: oldEP}

	cases := []struct {
		name string
		ep   appauth.Endpoint
	}{
		{name: "endpoint changed", ep: appauth.Endpoint{URL: "https://app.example/new", Audience: "app-old"}},
		{name: "audience changed", ep: appauth.Endpoint{URL: "https://app.example/old", Audience: "app-new"}},
		{name: "both changed", ep: appauth.Endpoint{URL: "https://app.example/new", Audience: "app-new"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			current := appauth.Issuer{
				Iss: issuerID,
				Capabilities: map[appauth.Capability]appauth.Endpoint{
					appauth.CapContext: tc.ep,
				},
			}
			ep, status := appauth.EffectiveCapability(snapshot, current, appauth.CapContext)
			if ep != (appauth.Endpoint{}) {
				t.Errorf("EffectiveCapability endpoint = %+v, want none: the suspended capability must make no calls", ep)
			}
			if status != appauth.CapabilitySuspended {
				t.Fatalf("status = %q, want %q", status, appauth.CapabilitySuspended)
			}
			if status == appauth.CapabilityRemoved {
				t.Fatal("a changed endpoint or audience must suspend, not remove")
			}
		})
	}

	t.Run("unchanged is active", func(t *testing.T) {
		current := appauth.Issuer{
			Iss: issuerID,
			Capabilities: map[appauth.Capability]appauth.Endpoint{
				appauth.CapContext: oldEP,
			},
		}
		ep, status := appauth.EffectiveCapability(snapshot, current, appauth.CapContext)
		if status != appauth.CapabilityActive || ep != oldEP {
			t.Fatalf("unchanged = (%+v, %q), want (%+v, %q)", ep, status, oldEP, appauth.CapabilityActive)
		}
	})

	t.Run("missing from current is removed", func(t *testing.T) {
		current := appauth.Issuer{Iss: issuerID}
		ep, status := appauth.EffectiveCapability(snapshot, current, appauth.CapContext)
		if status != appauth.CapabilityRemoved || ep != (appauth.Endpoint{}) {
			t.Fatalf("removed = (%+v, %q), want zero and %q", ep, status, appauth.CapabilityRemoved)
		}
	})

	t.Run("absent from snapshot is off", func(t *testing.T) {
		current := appauth.Issuer{
			Iss: issuerID,
			Capabilities: map[appauth.Capability]appauth.Endpoint{
				appauth.CapContext: oldEP,
			},
		}
		ep, status := appauth.EffectiveCapability(map[appauth.Capability]appauth.Endpoint{}, current, appauth.CapContext)
		if status != appauth.CapabilityOff || ep != (appauth.Endpoint{}) {
			t.Fatalf("off = (%+v, %q), want zero and %q", ep, status, appauth.CapabilityOff)
		}
	})
}

// startRegistryTestNATS starts an in-process NATS JetStream server whose
// lifetime the test controls, returns a JetStream handle and a shutdown
// function that stops the server.
func startRegistryTestNATS(t *testing.T) (*nats.Conn, jetstream.JetStream, func()) {
	t.Helper()
	srv, err := natsserver.NewServer(&natsserver.Options{
		Host:      "127.0.0.1",
		Port:      -1,
		JetStream: true,
		StoreDir:  t.TempDir(),
		NoLog:     true,
		NoSigs:    true,
	})
	if err != nil {
		t.Fatalf("nats server: %v", err)
	}
	go srv.Start()
	if !srv.ReadyForConnections(10 * time.Second) {
		srv.Shutdown()
		t.Fatal("nats server not ready")
	}
	t.Cleanup(srv.Shutdown)

	nc, err := nats.Connect(srv.ClientURL(),
		nats.ReconnectWait(50*time.Millisecond),
		nats.MaxReconnects(-1))
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(nc.Close)
	js, err := jetstream.New(nc)
	if err != nil {
		t.Fatalf("jetstream: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := natsx.EnsureStreams(ctx, js, 1); err != nil {
		t.Fatalf("EnsureStreams: %v", err)
	}
	return nc, js, srv.Shutdown
}
