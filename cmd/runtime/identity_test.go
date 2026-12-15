package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-jose/go-jose/v4"

	"github.com/laenenai/agent-runtime/internal/toolauth"
)

// TestUnsignedRequestRejected pins the SDK endpoint's request identity: with
// the Restate public key configured, a request that carries no signed identity
// is refused before discovery or invocation.
func TestUnsignedRequestRejected(t *testing.T) {
	t.Parallel()

	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate identity key: %v", err)
	}

	handler, err := newRestateServer(restatePublicKey(pub)).Handler()
	if err != nil {
		t.Fatalf("build endpoint: %v", err)
	}

	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/discover", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unsigned discovery status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
}

// TestRuntimeServesJWKS proves the runtime publishes the key agentgateway and
// toolsd verify tool tokens against, and that the Restate endpoint keeps its
// own routes.
func TestRuntimeServesJWKS(t *testing.T) {
	t.Parallel()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	kid, err := toolauth.KeyID(pub)
	if err != nil {
		t.Fatalf("KeyID: %v", err)
	}
	signer := toolauth.NewSigner(priv, kid)

	restate := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	handler := runtimeHandler(restate, signer)

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/.well-known/jwks.json", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("JWKS status = %d, want %d", rec.Code, http.StatusOK)
	}
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(rec.Body.Bytes(), &set); err != nil {
		t.Fatalf("decode JWKS: %v", err)
	}
	if len(set.Keys) != 1 || set.Keys[0].KeyID != kid {
		t.Fatalf("JWKS keys = %d, want the runtime kid", len(set.Keys))
	}

	req = httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/discover", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("Restate route status = %d, want %d", rec.Code, http.StatusNoContent)
	}
}

// restatePublicKey renders a public key in the compact form Restate's
// WithIdentityV1 expects: "publickeyv1_" followed by the base58 encoding of
// the 32 key bytes.
func restatePublicKey(pub ed25519.PublicKey) string {
	const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

	// Preserve leading zero bytes as leading '1' digits, as Bitcoin base58
	// does.
	zeros := 0
	for zeros < len(pub) && pub[zeros] == 0 {
		zeros++
	}
	n := new(big.Int).SetBytes(pub[zeros:])
	base := big.NewInt(58)
	mod := new(big.Int)
	var out []byte
	for n.Sign() > 0 {
		n.DivMod(n, base, mod)
		out = append(out, alphabet[mod.Int64()])
	}
	for i := 0; i < zeros; i++ {
		out = append(out, '1')
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return "publickeyv1_" + string(out)
}
