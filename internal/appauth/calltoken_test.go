package appauth_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/toolauth"
)

const (
	callTyp     = "runtime-call+jwt"
	callTestKID = "call-test-kid"
	// ulid is one Crockford-base32 id of the shape the contract uses.
	ulid = "01JFQ7Z8K3M9X2C4V6B8N0P1R3"
)

// callSigner returns a signer with a fresh Ed25519 key, its public half and
// the kid the tokens must name.
func callSigner(t *testing.T) (*toolauth.Signer, ed25519.PublicKey, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate Ed25519 key: %v", err)
	}
	return toolauth.NewSigner(priv, callTestKID), pub, callTestKID
}

// decodeCompact returns the protected header and payload of a compact JWS as
// JSON objects.
func decodeCompact(t *testing.T, raw string) (map[string]any, map[string]any) {
	t.Helper()
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		t.Fatalf("token has %d parts, want 3", len(parts))
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatalf("decode header: %v", err)
	}
	payloadJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	var header, claims map[string]any
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		t.Fatalf("unmarshal header: %v", err)
	}
	if err := json.Unmarshal(payloadJSON, &claims); err != nil {
		t.Fatalf("unmarshal claims: %v", err)
	}
	return header, claims
}

// callBinding is a complete run binding of the shape a App run carries.
func callBinding() appauth.RunBinding {
	return appauth.RunBinding{
		App:    tenancy.IssuerKeyFor(issuerID).String(),
		Sub:    "idn_" + ulid,
		Tenant: "org_" + ulid,
		Thread: "thr_" + strings.Repeat("a", 64),
		Space:  "spc_" + ulid,
		MJTI:   "jti_" + ulid,
	}
}

// skillAct is a qualified space-skill actor with a v1 hash.
func skillAct() appauth.Act {
	return appauth.Act{
		Kind: "skill",
		Name: "space/spc_" + ulid + "/pdf-extractor",
		Hash: "sha256:" + strings.Repeat("b", 64),
	}
}

func TestMintCallShape(t *testing.T) {
	t.Parallel()
	signer, pub, kid := callSigner(t)
	now := time.Date(2026, 12, 17, 10, 30, 0, 0, time.UTC)
	b := callBinding()

	raw, err := appauth.MintCall(signer, deploymentID, b, "kin-memory", "memory.search", skillAct(), now)
	if err != nil {
		t.Fatalf("MintCall: %v", err)
	}
	header, claims := decodeCompact(t, raw)

	if header["alg"] != "EdDSA" {
		t.Fatalf("alg = %v, want EdDSA", header["alg"])
	}
	if header["typ"] != callTyp {
		t.Fatalf("typ = %v, want %s", header["typ"], callTyp)
	}
	if header["kid"] != kid {
		t.Fatalf("kid = %v, want %s", header["kid"], kid)
	}

	signed, err := jose.ParseSignedCompact(raw, []jose.SignatureAlgorithm{jose.EdDSA})
	if err != nil {
		t.Fatalf("parse signed token: %v", err)
	}
	if _, err := signed.Verify(pub); err != nil {
		t.Fatalf("signature does not verify with the current key: %v", err)
	}

	wantKeys := map[string]bool{
		"iss": true, "aud": true, "app": true, "sub": true, "tenant": true, "space": true,
		"thread": true, "mjti": true, "act": true, "scope": true, "jti": true,
		"iat": true, "exp": true,
	}
	if len(claims) != len(wantKeys) {
		t.Fatalf("claims = %v, want exactly the contract's list", claims)
	}
	for key := range claims {
		if !wantKeys[key] {
			t.Fatalf("unexpected claim %q in %v", key, claims)
		}
	}
	if _, ok := claims["agent"]; ok {
		t.Fatal("agent is present on a binding without one")
	}
	if _, ok := claims["grant"]; ok {
		t.Fatal("grant is present on a binding without one")
	}

	if claims["iss"] != deploymentID {
		t.Fatalf("iss = %v, want %s", claims["iss"], deploymentID)
	}
	if claims["aud"] != "kin-memory" {
		t.Fatalf("aud = %v, want kin-memory", claims["aud"])
	}
	if want := tenancy.IssuerKeyFor(issuerID).String(); claims["app"] != want {
		t.Fatalf("app = %v, want %s", claims["app"], want)
	}
	if claims["sub"] != b.Sub || claims["tenant"] != b.Tenant ||
		claims["thread"] != b.Thread || claims["space"] != b.Space ||
		claims["mjti"] != b.MJTI || claims["scope"] != "memory.search" {
		t.Fatalf("binding claims = %v, want the run binding", claims)
	}
	if jti, _ := claims["jti"].(string); jti == "" || len(jti) > 128 {
		t.Fatalf("jti = %q, want a unique audit id", jti)
	}

	act, ok := claims["act"].(map[string]any)
	if !ok {
		t.Fatalf("act = %v, want an object", claims["act"])
	}
	if act["kind"] != "skill" || act["name"] != skillAct().Name || act["hash"] != skillAct().Hash {
		t.Fatalf("act = %v, want the skill actor", act)
	}

	iat := int64(claims["iat"].(float64))
	exp := int64(claims["exp"].(float64))
	if iat != now.Unix() || exp-iat != 60 {
		t.Fatalf("iat/exp = %d/%d, want %d/%d", iat, exp, now.Unix(), now.Unix()+60)
	}
}

func TestMintCallActTable(t *testing.T) {
	t.Parallel()
	signer, _, _ := callSigner(t)
	now := time.Date(2026, 12, 17, 10, 30, 0, 0, time.UTC)
	b := callBinding()

	cases := []struct {
		name    string
		aud     string
		scope   string
		kind    string
		wantErr bool
	}{
		{"skills_rejects_skill_actor", "kin-skills", "skills.fetch", "skill", true},
		{"agents_rejects_runtime_scope_skill_actor", "kin-agents", "run.context", "skill", true},
		{"memory_rejects_runtime_actor", "kin-memory", "memory.search", "runtime", true},
		{"custom_audience_allowed", "app-other", "skills.fetch", "runtime", false},
		{"agents_run_context", "kin-agents", "run.context", "runtime", false},
		{"agents_run_land", "kin-agents", "run.land", "runtime", false},
		{"memory_skill_search", "kin-memory", "memory.search", "skill", false},
		{"memory_tool_write", "kin-memory", "memory.write", "tool", false},
		{"files_tool_read", "kin-files", "files.read", "tool", false},
		{"files_skill_write", "kin-files", "files.write", "skill", false},
		{"skills_thread_settings", "kin-skills", "threads.settings", "runtime", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			act := appauth.Act{Kind: "runtime", Name: "agent-runtime"}
			switch tc.kind {
			case "skill":
				act = skillAct()
			case "tool":
				act = appauth.Act{Kind: "tool", Name: "mcp/con_" + ulid + "/search"}
			}
			_, err := appauth.MintCall(signer, deploymentID, b, tc.aud, tc.scope, act, now)
			if (err != nil) != tc.wantErr {
				t.Fatalf("MintCall(%s, %s, %s) error = %v, wantErr %v",
					tc.aud, tc.scope, tc.kind, err, tc.wantErr)
			}
		})
	}
}

// TestMintCallSpaceOptional proves a call token copies an empty space as given
// (erratum E-4) and still refuses a malformed non-empty one.
func TestMintCallSpaceOptional(t *testing.T) {
	t.Parallel()
	signer, _, _ := callSigner(t)
	now := time.Date(2026, 12, 17, 10, 30, 0, 0, time.UTC)
	runtimeAct := appauth.Act{Kind: "runtime", Name: "agent-runtime"}

	empty := callBinding()
	empty.Space = ""
	raw, err := appauth.MintCall(signer, deploymentID, empty, "app-aud", "run.context", runtimeAct, now)
	if err != nil {
		t.Fatalf("MintCall with an empty space: %v", err)
	}
	_, claims := decodeCompact(t, raw)
	if space, ok := claims["space"]; !ok || space != "" {
		t.Fatalf("space claim = %v (present %v), want an empty string", space, ok)
	}

	bad := callBinding()
	bad.Space = "bad space"
	if _, err := appauth.MintCall(signer, deploymentID, bad, "app-aud", "run.context", runtimeAct, now); !errors.Is(err, appauth.ErrRefused) {
		t.Fatalf("MintCall with a malformed space: %v, want ErrRefused", err)
	}
}

// TestCallTokenCarriesAppClaim proves every call token names the issuer entry it
// is meant for in the `app` claim, and that a token without one is refused.
func TestCallTokenCarriesAppClaim(t *testing.T) {
	t.Parallel()
	signer, _, _ := callSigner(t)
	now := time.Date(2026, 12, 17, 10, 30, 0, 0, time.UTC)
	b := callBinding()
	raw, err := appauth.MintCall(signer, deploymentID, b, "app-aud", "run.context", appauth.Act{Kind: "runtime", Name: "agent-runtime"}, now)
	if err != nil {
		t.Fatalf("MintCall: %v", err)
	}
	_, claims := decodeCompact(t, raw)
	if claims["app"] != b.App {
		t.Fatalf("app claim = %v, want %q", claims["app"], b.App)
	}

	withoutApp := b
	withoutApp.App = ""
	if _, err := appauth.MintCall(signer, deploymentID, withoutApp, "app-aud", "run.context", appauth.Act{Kind: "runtime", Name: "agent-runtime"}, now); err == nil {
		t.Fatal("MintCall without an app claim succeeded")
	}

	issURL := b
	issURL.App = issuerID
	if _, err := appauth.MintCall(signer, deploymentID, issURL, "app-aud", "run.context", appauth.Act{Kind: "runtime", Name: "agent-runtime"}, now); !errors.Is(err, appauth.ErrRefused) {
		t.Fatalf("MintCall with an iss URL as app: %v, want ErrRefused", err)
	}
}

// TestActTableByScope proves the actor rules are keyed by scope, not by a fixed
// set of audiences: an app chooses its audiences.
func TestActTableByScope(t *testing.T) {
	t.Parallel()
	signer, _, _ := callSigner(t)
	now := time.Date(2026, 12, 17, 10, 30, 0, 0, time.UTC)
	b := callBinding()
	runtimeAct := appauth.Act{Kind: "runtime", Name: "agent-runtime"}
	toolAct := appauth.Act{Kind: "tool", Name: "mcp/con_" + ulid + "/search"}

	cases := []struct {
		name    string
		aud     string
		scope   string
		act     appauth.Act
		wantErr bool
	}{
		{"runtime_scope_app_audience", "app-context-aud", "skills.fetch", runtimeAct, false},
		{"memory_scope_runtime_refused", "app-context-aud", "memory.search", runtimeAct, true},
		{"memory_scope_skill_allowed", "memory-aud", "memory.search", skillAct(), false},
		{"files_scope_tool_allowed", "files-aud", "files.read", toolAct, false},
		{"files_scope_runtime_refused", "files-aud", "files.read", runtimeAct, true},
		{"jobs_scope_runtime_allowed", "jobs-aud", "jobs.report", runtimeAct, false},
		{"unknown_scope_refused", "app-context-aud", "telemetry.write", runtimeAct, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := appauth.MintCall(signer, deploymentID, b, tc.aud, tc.scope, tc.act, now)
			if (err != nil) != tc.wantErr {
				t.Fatalf("MintCall(%s, %s, %s) error = %v, wantErr %v",
					tc.aud, tc.scope, tc.act.Kind, err, tc.wantErr)
			}
		})
	}
}

func TestMintCallSize(t *testing.T) {
	t.Parallel()
	signer, _, _ := callSigner(t)
	now := time.Date(2026, 12, 17, 10, 30, 0, 0, time.UTC)

	b := appauth.RunBinding{
		App:    tenancy.IssuerKeyFor(issuerID).String(),
		Sub:    "idn_" + ulid,
		Tenant: "org_" + ulid,
		Thread: "thr_" + strings.Repeat("a", 64),
		Space:  "spc_" + ulid,
		MJTI:   "jti_" + ulid,
		Agent:  "agt_" + ulid,
		Grant:  "grn_" + ulid,
	}
	raw, err := appauth.MintCall(signer, deploymentID, b, "kin-memory", "memory.search", skillAct(), now)
	if err != nil {
		t.Fatalf("MintCall: %v", err)
	}
	if len(raw) > appauth.MaxTokenBytes {
		t.Fatalf("token is %d bytes, want at most %d", len(raw), appauth.MaxTokenBytes)
	}
}

func TestToolTokenNotCallToken(t *testing.T) {
	t.Parallel()
	signer, _, _ := callSigner(t)

	toolToken, err := signer.MintService("agentgateway", "tools/list")
	if err != nil {
		t.Fatalf("MintService: %v", err)
	}
	header, _ := decodeCompact(t, toolToken)
	if header["typ"] == callTyp {
		t.Fatalf("tool token typ = %v, must not be %s", header["typ"], callTyp)
	}
}
