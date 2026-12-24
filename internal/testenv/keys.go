package testenv

import (
	"context"
	"crypto/rand"
	"testing"

	"github.com/laenenai/agent-runtime/internal/keyring"
	"github.com/laenenai/agent-runtime/internal/keyring/keymanager/local"
)

// Keys returns an in-process key manager backed by memory. It is the same
// keyring port OpenBao transit implements, so a test can exercise the sealed
// workspace — a run's uploads, archives, exports and full outputs — without a
// container. Production wires the OpenBao adapter in cmd/runtime and
// cmd/apigw instead.
//
// It never fails to build: a broken key manager is a test-harness bug, and a
// missing container would only hide it.
func Keys(t *testing.T) keyring.KeyManager {
	return KeysContext(context.Background(), t)
}

// KeysContext is Keys with the caller's lifetime for key-manager operations.
func KeysContext(ctx context.Context, t *testing.T) keyring.KeyManager {
	t.Helper()
	root := make([]byte, local.MinRootKeyLen)
	if _, err := rand.Read(root); err != nil {
		t.Fatalf("testenv: keys: %v", err)
	}
	km, err := local.Open(ctx, local.Config{
		RootKey: root,
		Store:   local.NewMemKEKStore(),
	})
	if err != nil {
		t.Fatalf("testenv: keys: %v", err)
	}
	t.Cleanup(func() { _ = km.Close() })
	return km
}
