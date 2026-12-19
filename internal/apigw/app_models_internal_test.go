package apigw

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// unpinnedRegistryForListModels returns a development registry whose issuer has
// no client-certificate pin.
func unpinnedRegistryForListModels(t *testing.T) *appauth.Registry {
	t.Helper()
	path := filepath.Join(t.TempDir(), "issuers.yaml")
	doc := `deployment_id: agent-runtime:test
issuers:
  - iss: https://app.example
    name: app-example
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

// TestListModelsAuthRefusesProductionUnpinnedIssuerInKV proves a raw unpinned
// issuer written straight into a production registry's KV bucket does not open
// the loopback no-certificate path.
func TestListModelsAuthRefusesProductionUnpinnedIssuerInKV(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	reg, err := appauth.LoadIssuersFromKV(ctx, js, true)
	if err != nil {
		t.Fatalf("LoadIssuersFromKV: %v", err)
	}
	kv, err := js.KeyValue(ctx, natsx.KVIssuers)
	if err != nil {
		t.Fatalf("open issuer kv: %v", err)
	}
	rec := map[string]any{
		"deployment_id": "agent-runtime:test",
		"generation":    uint64(1),
		"iss":           "https://app.example",
		"name":          "app-example",
		"jwks_url":      "https://app.example/jwks.json",
	}
	data, err := json.Marshal(rec)
	if err != nil {
		t.Fatalf("marshal issuer record: %v", err)
	}
	if _, err := kv.Put(ctx, tenancy.IssuerKeyFor(rec["iss"].(string)).String(), data); err != nil {
		t.Fatalf("put issuer record: %v", err)
	}
	a := &api{app: reg}
	if err := a.authorizeListModels(ctx, "127.0.0.1:41234"); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("loopback without cert on production unpinned KV: code = %v, want Unauthenticated (err: %v)", connect.CodeOf(err), err)
	}
}
