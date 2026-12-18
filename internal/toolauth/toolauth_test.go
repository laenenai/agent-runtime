package toolauth

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/authn/authtest"
)

func newKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return pub, priv
}

func newSigner(t *testing.T) *Signer {
	t.Helper()
	_, priv := newKey(t)
	kid, err := KeyID(priv.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatalf("KeyID: %v", err)
	}
	return NewSigner(priv, kid)
}

func runClaims() authn.RunClaims {
	return authn.RunClaims{
		Issuer:  authtest.DefaultIssuer,
		Subject: "u1",
		Tenant:  "t1",
		Space:   "s1",
		Thread:  "th1",
		Label:   "internal",
		Roles:   []string{"member", "approver"},
	}
}

func act() Act { return Act{Run: "r1", Thread: "th1"} }

func jwksServer(t *testing.T, signer *Signer) *httptest.Server {
	t.Helper()
	data := signer.JWKS()
	if data == nil {
		t.Fatal("signer published no JWKS")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(data)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestMintAndVerify(t *testing.T) {
	t.Parallel()

	signer := newSigner(t)
	raw, err := signer.Mint(runClaims(), act(), "tools", "fx_convert")
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	srv := jwksServer(t, signer)
	v := NewToolVerifier(srv.URL, "tools")

	got, err := v.Verify(context.Background(), raw)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if got.Issuer != Issuer || got.Subject != "u1" || got.Tenant != "t1" ||
		got.Space != "s1" || got.Thread != "th1" || got.Label != "internal" {
		t.Errorf("identity = %+v", got)
	}
	if got.Run != "r1" || got.ActSubject != Issuer {
		t.Errorf("act = run %q sub %q, want r1 / %q", got.Run, got.ActSubject, Issuer)
	}
	if got.Target != "tools" || got.Scope != "fx_convert" {
		t.Errorf("aud/scope = %q/%q, want tools/fx_convert", got.Target, got.Scope)
	}
	if len(got.Roles) != 2 || got.Roles[0] != "member" || got.Roles[1] != "approver" {
		t.Errorf("roles = %v", got.Roles)
	}
	if lifetime := got.ExpiresAt.Sub(got.IssuedAt); lifetime != ToolLifetime {
		t.Errorf("lifetime = %v, want %v", lifetime, ToolLifetime)
	}
}

// TestToolTokenSpaceOptional proves a tool token for a space-less run mints and
// verifies (erratum E-4), and a malformed non-empty space is refused on both
// the minting and verifying sides.
func TestToolTokenSpaceOptional(t *testing.T) {
	t.Parallel()
	signer := newSigner(t)

	empty := runClaims()
	empty.Space = ""
	raw, err := signer.Mint(empty, act(), "tools", "fx_convert")
	if err != nil {
		t.Fatalf("Mint with an empty space: %v", err)
	}
	srv := jwksServer(t, signer)
	got, err := NewToolVerifier(srv.URL, "tools").Verify(context.Background(), raw)
	if err != nil {
		t.Fatalf("Verify token with an empty space: %v", err)
	}
	if got.Space != "" {
		t.Fatalf("verified space = %q, want empty", got.Space)
	}

	bad := runClaims()
	bad.Space = "bad space"
	if _, err := signer.Mint(bad, act(), "tools", "fx_convert"); err == nil {
		t.Fatal("Mint accepted a malformed space")
	}
	rawBad, err := signer.mintAt(time.Now(), bad, act(), "tools", "fx_convert")
	if err != nil {
		t.Fatalf("mintAt malformed space: %v", err)
	}
	if _, err := NewToolVerifier(srv.URL, "tools").Verify(context.Background(), rawBad); !errors.Is(err, ErrInvalidToolToken) {
		t.Fatalf("Verify malformed-space token = %v, want ErrInvalidToolToken", err)
	}
}

func TestToolTokenRejectedWithWrongAud(t *testing.T) {
	t.Parallel()

	signer := newSigner(t)
	raw, err := signer.Mint(runClaims(), act(), "notes", "notes.list")
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	srv := jwksServer(t, signer)

	if _, err := NewToolVerifier(srv.URL, "tools").Verify(context.Background(), raw); !errors.Is(err, ErrInvalidToolToken) {
		t.Fatalf("a token aud=notes verified for tools: %v", err)
	}
	if _, err := NewToolVerifier(srv.URL, "notes").Verify(context.Background(), raw); err != nil {
		t.Fatalf("Verify for its own audience: %v", err)
	}
}

func TestExpiredToolTokenRejected(t *testing.T) {
	t.Parallel()

	signer := newSigner(t)
	raw, err := signer.mintAt(time.Now().Add(-2*time.Minute), runClaims(), act(), "tools", "fx_convert")
	if err != nil {
		t.Fatalf("mintAt: %v", err)
	}
	srv := jwksServer(t, signer)
	if _, err := NewToolVerifier(srv.URL, "tools").Verify(context.Background(), raw); !errors.Is(err, ErrInvalidToolToken) {
		t.Fatalf("expired token verified: %v", err)
	}
}

func TestKeyRotationAcceptsPrevious(t *testing.T) {
	t.Parallel()

	oldPub, oldKey := newKey(t)
	newPub, newKey := newKey(t)
	oldKID, err := KeyID(oldPub)
	if err != nil {
		t.Fatalf("old KeyID: %v", err)
	}
	newKID, err := KeyID(newPub)
	if err != nil {
		t.Fatalf("new KeyID: %v", err)
	}

	oldSigner := NewSigner(oldKey, oldKID)
	oldToken, err := oldSigner.Mint(runClaims(), act(), "tools", "fx_convert")
	if err != nil {
		t.Fatalf("old Mint: %v", err)
	}

	rotated := NewSigner(newKey, newKID).WithPrevious(oldKey, oldKID)
	newToken, err := rotated.Mint(runClaims(), act(), "tools", "fx_convert")
	if err != nil {
		t.Fatalf("new Mint: %v", err)
	}

	var set jose.JSONWebKeySet
	if err := json.Unmarshal(rotated.JWKS(), &set); err != nil {
		t.Fatalf("decode JWKS: %v", err)
	}
	if len(set.Keys) != 2 {
		t.Fatalf("JWKS has %d keys, want 2", len(set.Keys))
	}

	srv := jwksServer(t, rotated)
	v := NewToolVerifier(srv.URL, "tools")
	for name, raw := range map[string]string{"previous": oldToken, "current": newToken} {
		if _, err := v.Verify(context.Background(), raw); err != nil {
			t.Errorf("%s token after rotation: %v", name, err)
		}
	}
}

// TestToolVerifierRejectsRunToken proves token confusion is closed: a token
// signed with the runtime's key but carrying the app's issuer and the
// agent-runtime audience is not a tool token.
func TestToolVerifierRejectsRunToken(t *testing.T) {
	t.Parallel()

	pub, priv := newKey(t)
	kid, err := KeyID(pub)
	if err != nil {
		t.Fatalf("KeyID: %v", err)
	}
	signer := NewSigner(priv, kid)

	app, err := authtest.New()
	if err != nil {
		t.Fatalf("authtest.New: %v", err)
	}
	runToken, err := app.Mint(runClaims(), authtest.Options{Key: priv, KeyID: kid})
	if err != nil {
		t.Fatalf("mint run token: %v", err)
	}

	srv := jwksServer(t, signer)
	if _, err := NewToolVerifier(srv.URL, "tools").Verify(context.Background(), runToken); !errors.Is(err, ErrInvalidToolToken) {
		t.Fatalf("run token verified as a tool token: %v", err)
	}
}

func TestToolVerifierRejectsOtherAlgorithms(t *testing.T) {
	t.Parallel()

	signer := newSigner(t)
	srv := jwksServer(t, signer)

	payload, err := json.Marshal(tokenClaims{
		Iss: Issuer, Sub: "u1", Aud: audience{"tools"},
		Exp: time.Now().Add(time.Minute).Unix(), Iat: time.Now().Unix(),
		Tenant: "t1", Space: "s1", Thread: "th1", Scope: "fx_convert",
		Act: tokenAct{Sub: Issuer, Run: "r1", Thread: "th1"},
	})
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	hs, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: []byte(strings.Repeat("s", 32))}, nil)
	if err != nil {
		t.Fatalf("HS256 signer: %v", err)
	}
	signed, err := hs.Sign(payload)
	if err != nil {
		t.Fatalf("HS256 sign: %v", err)
	}
	raw, err := signed.CompactSerialize()
	if err != nil {
		t.Fatalf("HS256 serialize: %v", err)
	}

	if _, err := NewToolVerifier(srv.URL, "tools").Verify(context.Background(), raw); !errors.Is(err, ErrInvalidToolToken) {
		t.Fatalf("HS256 token verified: %v", err)
	}
}

func TestMintRejectsInvalidIdentity(t *testing.T) {
	t.Parallel()

	signer := newSigner(t)
	tests := map[string]struct {
		run    authn.RunClaims
		act    Act
		target string
		tool   string
	}{
		"empty subject":     {run: func() authn.RunClaims { c := runClaims(); c.Subject = ""; return c }(), act: act(), target: "tools", tool: "fx_convert"},
		"subject wildcard":  {run: func() authn.RunClaims { c := runClaims(); c.Subject = "u.*"; return c }(), act: act(), target: "tools", tool: "fx_convert"},
		"empty tenant":      {run: func() authn.RunClaims { c := runClaims(); c.Tenant = ""; return c }(), act: act(), target: "tools", tool: "fx_convert"},
		"malformed space":   {run: func() authn.RunClaims { c := runClaims(); c.Space = "bad space"; return c }(), act: act(), target: "tools", tool: "fx_convert"},
		"invalid role":      {run: func() authn.RunClaims { c := runClaims(); c.Roles = []string{"a/b"}; return c }(), act: act(), target: "tools", tool: "fx_convert"},
		"missing act run":   {run: runClaims(), act: Act{Thread: "th1"}, target: "tools", tool: "fx_convert"},
		"different thread":  {run: runClaims(), act: Act{Run: "r1", Thread: "th2"}, target: "tools", tool: "fx_convert"},
		"empty target":      {run: runClaims(), act: act(), target: "", tool: "fx_convert"},
		"target with space": {run: runClaims(), act: act(), target: "a b", tool: "fx_convert"},
		"tool with space":   {run: runClaims(), act: act(), target: "tools", tool: "fx convert"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := signer.Mint(tt.run, tt.act, tt.target, tt.tool); err == nil {
				t.Fatal("Mint accepted invalid input")
			}
		})
	}
}

func TestMintService(t *testing.T) {
	t.Parallel()

	signer := newSigner(t)
	raw, err := signer.MintService("agentgateway", "tools/list")
	if err != nil {
		t.Fatalf("MintService: %v", err)
	}
	srv := jwksServer(t, signer)
	got, err := NewToolVerifier(srv.URL, "agentgateway").Verify(context.Background(), raw)
	if err != nil {
		t.Fatalf("Verify service token: %v", err)
	}
	if got.Subject != Issuer || got.Scope != "tools/list" || got.Run != "" {
		t.Errorf("service claims = %+v", got)
	}
}

func TestLoadSignerFromFile(t *testing.T) {
	pub, priv := newKey(t)
	kid, err := KeyID(pub)
	if err != nil {
		t.Fatalf("KeyID: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	path := filepath.Join(t.TempDir(), "tool-signing.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	t.Setenv(EnvKeyFile, path)
	t.Setenv(EnvKeyID, kid)
	t.Setenv(EnvPreviousKeyFile, "")
	t.Setenv(EnvPreviousKeyID, "")
	t.Setenv(EnvBaoPath, "")

	signer, err := LoadSignerFromEnv(context.Background())
	if err != nil {
		t.Fatalf("LoadSignerFromEnv: %v", err)
	}
	if signer == nil {
		t.Fatal("LoadSignerFromEnv returned no signer")
	}
	raw, err := signer.Mint(runClaims(), act(), "tools", "fx_convert")
	if err != nil {
		t.Fatalf("Mint with loaded key: %v", err)
	}
	if raw == "" {
		t.Fatal("empty token")
	}
}

func TestLoadSignerRejectsReadableKey(t *testing.T) {
	_, priv := newKey(t)
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	path := filepath.Join(t.TempDir(), "tool-signing.pem")
	//nolint:gosec // deliberately world-readable: the loader must refuse it
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o644); err != nil {
		t.Fatalf("write key: %v", err)
	}
	t.Setenv(EnvKeyFile, path)
	t.Setenv(EnvBaoPath, "")
	if _, err := LoadSignerFromEnv(context.Background()); err == nil {
		t.Fatal("LoadSignerFromEnv accepted a group/world-readable key")
	}
}

func TestLoadSignerFromBao(t *testing.T) {
	_, priv := newKey(t)
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	pemKey := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	const token = "test-bao-token"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/secret/data/tool-signing" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("X-Vault-Token") != token {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"data": map[string]any{"current": pemKey, "current_kid": "bao-kid"},
			},
		})
	}))
	t.Cleanup(srv.Close)

	t.Setenv(EnvKeyFile, "")
	t.Setenv("BAO_ADDR", srv.URL)
	t.Setenv("BAO_TOKEN", token)
	t.Setenv(EnvBaoPath, "secret/data/tool-signing")

	signer, err := LoadSignerFromEnv(context.Background())
	if err != nil {
		t.Fatalf("LoadSignerFromEnv: %v", err)
	}
	if signer == nil {
		t.Fatal("LoadSignerFromEnv returned no signer")
	}
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(signer.JWKS(), &set); err != nil {
		t.Fatalf("decode JWKS: %v", err)
	}
	if len(set.Keys) != 1 || set.Keys[0].KeyID != "bao-kid" {
		t.Errorf("JWKS kids = %v, want [bao-kid]", keyIDs(set))
	}
}

func keyIDs(set jose.JSONWebKeySet) []string {
	ids := make([]string, 0, len(set.Keys))
	for _, key := range set.Keys {
		ids = append(ids, key.KeyID)
	}
	return ids
}
