package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/laenenai/agent-runtime/internal/callerauth"
)

// TestBridgeCallerSigner (R3 Task 16c): a production bridge refuses to start
// without its caller key; with one it signs as the bridge role.
func TestBridgeCallerSigner(t *testing.T) {
	for _, k := range []string{callerauth.EnvSigningKeyFile, callerauth.EnvSigningKeyID, callerauth.EnvSigningKeyBao} {
		t.Setenv(k, "")
	}
	ctx := context.Background()
	t.Setenv("RUNTIME_ENV", "production")
	if _, err := loadCallerSigner(ctx); err == nil {
		t.Fatal("a production bridge started without its caller key")
	}
	t.Setenv("RUNTIME_ENV", "prod")
	if _, err := loadCallerSigner(ctx); err == nil {
		t.Fatal("an unknown RUNTIME_ENV was accepted")
	}
	t.Setenv("RUNTIME_ENV", "")
	if s, err := loadCallerSigner(ctx); err != nil || s != nil {
		t.Fatalf("development bridge without a key = %v, %v; want unsigned", s, err)
	}

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "caller-bridge.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("RUNTIME_ENV", "production")
	t.Setenv(callerauth.EnvSigningKeyFile, path)
	t.Setenv(callerauth.EnvSigningKeyID, "br-1")
	s, err := loadCallerSigner(ctx)
	if err != nil || s == nil || s.Caller() != callerauth.RoleBridge {
		t.Fatalf("production bridge with a key = %v, %v; want a bridge signer", s, err)
	}
}
