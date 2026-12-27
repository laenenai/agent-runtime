package apphosttest

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/apphost/config"
	"github.com/laenenai/agent-runtime/sdk/go/core"
)

// Runtime is a fake runtime deployment for tests: one Ed25519 signing key, a
// JWKS served over TLS at a URL the app pins, and a runtime-call+jwt minter.
type Runtime struct {
	DeploymentID string
	// Now is the clock Mint signs with. Nil means time.Now.
	Now func() time.Time

	key        ed25519.PrivateKey
	pub        ed25519.PublicKey
	kid        string
	srv        *httptest.Server
	jtiCounter atomic.Int64
}

// NewRuntime creates a runtime deployment with a fresh key pair and a TLS
// JWKS server that is closed with the test.
func NewRuntime(t *testing.T, deploymentID string) *Runtime {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate runtime key: %v", err)
	}
	runtime := &Runtime{DeploymentID: deploymentID, key: priv, pub: pub, kid: "kid-" + deploymentID}
	runtime.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{runtime.JWK()}})
	}))
	t.Cleanup(runtime.srv.Close)
	return runtime
}

// JWK returns the runtime's published public key, the JWK its JWKS serves.
func (r *Runtime) JWK() map[string]any {
	return map[string]any{
		"kty": "OKP", "crv": "Ed25519", "kid": r.kid, "alg": "EdDSA", "use": "sig",
		"x": base64.RawURLEncoding.EncodeToString(r.pub),
	}
}

// JWKSURL returns the deployment's pinned JWKS location.
func (r *Runtime) JWKSURL() string { return r.srv.URL }

// HTTPClient returns an HTTP client that trusts the JWKS server.
func (r *Runtime) HTTPClient() *http.Client { return r.srv.Client() }

// Mint signs a runtime-call+jwt for app with the given scope, as the runtime
// does: the app's audience, the app key derived from the app's issuer, the
// runtime actor and a 60-second lifetime. mutate may change or delete any
// claim, so a test can mint a token that breaks exactly one rule.
func (r *Runtime) Mint(t *testing.T, app config.App, scope string, mutate func(map[string]any)) string {
	t.Helper()
	header, claims := r.TokenParts(t, app, scope, mutate)
	return r.Sign(t, header, claims)
}

// TokenParts returns the header and claims Mint would sign, without signing,
// so a test can break the header rules on purpose: the wrong alg or typ, or
// key-location headers a verifier must ignore.
func (r *Runtime) TokenParts(t *testing.T, app config.App, scope string, mutate func(map[string]any)) (header, claims map[string]any) {
	t.Helper()
	now := time.Now()
	if r.Now != nil {
		now = r.Now()
	}
	header = map[string]any{"alg": "EdDSA", "typ": "runtime-call+jwt", "kid": r.kid}
	claims = map[string]any{
		"iss":    r.DeploymentID,
		"aud":    app.SkillsAudience,
		"app":    core.AppKey(app.Issuer),
		"sub":    "idn_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
		"tenant": "org_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
		"space":  "spc_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
		"thread": "thr_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
		"mjti":   "msg_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
		"act":    map[string]any{"kind": "runtime", "name": "agent-runtime", "hash": ""},
		"scope":  scope,
		"jti":    fmt.Sprintf("call-%d", r.jtiCounter.Add(1)),
		"iat":    now.Unix(),
		"exp":    now.Unix() + 60,
	}
	if mutate != nil {
		mutate(claims)
	}
	return header, claims
}

// Sign signs any header and claims pair with the runtime key. It exists so
// tests can mint tokens that break the header rules on purpose.
func (r *Runtime) Sign(t *testing.T, header, claims map[string]any) string {
	t.Helper()
	headerJSON, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("marshal token header: %v", err)
	}
	payloadJSON, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal token claims: %v", err)
	}
	input := base64.RawURLEncoding.EncodeToString(headerJSON) + "." + base64.RawURLEncoding.EncodeToString(payloadJSON)
	return input + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(r.key, []byte(input)))
}
