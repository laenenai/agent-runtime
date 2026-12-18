package apigw

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"connectrpc.com/connect"

	"github.com/laenenai/agent-runtime/internal/appauth"
)

// unpinnedRegistryForListModels returns a development registry whose issuer has
// no client-certificate pin.
func unpinnedRegistryForListModels(t *testing.T) *appauth.Registry {
	t.Helper()
	path := filepath.Join(t.TempDir(), "issuers.yaml")
	doc := `deployment_id: agent-runtime:test
issuers:
  - iss: https://app.example
    jwks_url: https://app.example/jwks.json
    dev: true
`
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatalf("write issuer file: %v", err)
	}
	reg, err := appauth.LoadIssuers(path, false)
	if err != nil {
		t.Fatalf("load issuers: %v", err)
	}
	return reg
}

// TestListModelsAuthRefusesNonLoopbackPeerWithoutCert proves a non-loopback peer
// without a client certificate is refused even when the registry has an unpinned
// issuer, while a loopback peer in that same registry is allowed.
func TestListModelsAuthRefusesNonLoopbackPeerWithoutCert(t *testing.T) {
	t.Parallel()
	a := &api{app: unpinnedRegistryForListModels(t)}
	for _, addr := range []string{"127.0.0.1:41234", "[::1]:41234", "localhost:41234"} {
		if err := a.authorizeListModels(context.Background(), addr); err != nil {
			t.Errorf("loopback peer %q: %v", addr, err)
		}
	}
	for _, addr := range []string{"192.0.2.1:41234", "10.0.0.1:41234", ""} {
		if err := a.authorizeListModels(context.Background(), addr); connect.CodeOf(err) != connect.CodeUnauthenticated {
			t.Errorf("non-loopback peer %q: code = %v, want Unauthenticated (err: %v)", addr, connect.CodeOf(err), err)
		}
	}
}
