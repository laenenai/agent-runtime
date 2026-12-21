package main

import (
	"context"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// TestLoadIssuerRegistry proves the runtime loads its issuer registry from the
// issuers KV bucket whatever ISSUERS_FILE says, and refuses to start when the
// registry is empty: without an issuer no app run could be checked.
func TestLoadIssuerRegistry(t *testing.T) {
	t.Setenv("ISSUERS_FILE", "")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)

	if _, err := loadIssuerRegistry(ctx, js, false); err == nil || !strings.Contains(err.Error(), "the issuer registry is empty") {
		t.Fatalf("loadIssuerRegistry(empty bucket) = %v, want the empty-registry refusal", err)
	}

	desired, err := appauth.LoadIssuers(filepath.Join("..", "..", "deploy", "dev", "issuers.yaml"), false)
	if err != nil {
		t.Fatalf("LoadIssuers: %v", err)
	}
	if err := appauth.ApplyIssuers(ctx, js, desired, false, io.Discard); err != nil {
		t.Fatalf("ApplyIssuers: %v", err)
	}
	reg, err := loadIssuerRegistry(ctx, js, false)
	if err != nil {
		t.Fatalf("loadIssuerRegistry: %v", err)
	}
	if got := len(reg.Issuers()); got != 1 {
		t.Fatalf("issuers = %d, want the dev issuer", got)
	}
}

// TestLoadIssuerRegistryUnavailable proves an unreachable registry stops the
// runtime at start-up rather than leaving it to refuse every app run.
func TestLoadIssuerRegistryUnavailable(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := loadIssuerRegistry(ctx, nil, false); err == nil {
		t.Fatal("loadIssuerRegistry without JetStream succeeded")
	}
}
