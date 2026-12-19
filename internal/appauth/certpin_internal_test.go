package appauth

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// unvalidatedDuplicatePinRegistry builds a Registry directly, bypassing
// LoadIssuers, with two issuers whose pins normalize to the same value.
func unvalidatedDuplicatePinRegistry() *Registry {
	a := Issuer{
		Iss:              "https://a.example",
		Name:             "a-example",
		JWKSURL:          "https://a.example/jwks.json",
		DeploymentID:     "agent-runtime:test",
		ClientCertSHA256: strings.Repeat("AA:", 32),
	}
	b := Issuer{
		Iss:              "https://b.example",
		Name:             "b-example",
		JWKSURL:          "https://b.example/jwks.json",
		DeploymentID:     "agent-runtime:test",
		ClientCertSHA256: strings.Repeat("a", 64),
	}
	return &Registry{
		issuers: map[string]*issuerEntry{
			a.Iss: newIssuerEntry(nil, a),
			b.Iss: newIssuerEntry(nil, b),
		},
		keyOwners: map[string]string{},
	}
}

// TestApplyIssuersRejectsDuplicateCertPins proves the KV apply path validates
// the desired registry itself and writes nothing when two pins collide after
// normalization.
func TestApplyIssuersRejectsDuplicateCertPins(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err := ApplyIssuers(ctx, js, unvalidatedDuplicatePinRegistry(), false, io.Discard)
	if !errors.Is(err, ErrRefused) || strings.Contains(err.Error(), "name") {
		t.Fatalf("ApplyIssuers = %v, want ErrRefused for the pins, not the names", err)
	}
	kv, err := js.KeyValue(ctx, natsx.KVIssuers)
	if err != nil {
		t.Fatalf("open issuer kv: %v", err)
	}
	keys, err := kv.Keys(ctx)
	if err != nil && !errors.Is(err, jetstream.ErrNoKeysFound) {
		t.Fatalf("list issuer keys: %v", err)
	}
	if len(keys) != 0 {
		t.Fatalf("issuer keys after refused apply = %v, want none", keys)
	}
}

// TestHasUnpinnedIssuerRefusesProductionRegistry proves the production guard
// itself: even a production Registry whose in-memory entry has no pin never
// reports an unpinned issuer and therefore never opens the loopback exception.
func TestHasUnpinnedIssuerRefusesProductionRegistry(t *testing.T) {
	t.Parallel()
	issuer := Issuer{
		Iss:          "https://app.example",
		JWKSURL:      "https://app.example/jwks.json",
		DeploymentID: "agent-runtime:test",
	}
	r := &Registry{
		production: true,
		issuers: map[string]*issuerEntry{
			issuer.Iss: newIssuerEntry(nil, issuer),
		},
		keyOwners: map[string]string{},
	}
	unpinned, err := r.HasUnpinnedIssuer(context.Background())
	if err != nil {
		t.Fatalf("HasUnpinnedIssuer: %v", err)
	}
	if unpinned {
		t.Fatal("production registry reported an unpinned issuer")
	}
}
