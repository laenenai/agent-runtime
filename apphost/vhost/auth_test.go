package vhost_test

import (
	"crypto"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/apphost/apphosttest"
	"github.com/laenenai/agent-runtime/apphost/config"
	"github.com/laenenai/agent-runtime/apphost/ratelimit"
	"github.com/laenenai/agent-runtime/sdk/go/core"
)

const sixtyFourHex = "76fa5a5aa2d747e6b47dab38c428eaabc9e4848b647d9e67930f02cb90c2b273"

func refused(t *testing.T, recorder *httptest.ResponseRecorder) {
	t.Helper()
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d (body %q); want 401", recorder.Code, recorder.Body.String())
	}
	assertBody(t, recorder, `{"code":"unauthenticated"}`)
}

// AH-XAPP-1: A's token never works at B's host, whatever its aud or app say.
func TestCrossAppTokenRefused(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, ratelimit.Defaults)
	appA, appB := env.app(t, "appa"), env.app(t, "appb")

	validAtA := env.runtime.Mint(t, appA, "skills.status", nil)
	atB := env.do(http.MethodPost, hostB, hostB, statusPath, validAtA)
	refused(t, atB)
	if env.rpc.count() != 0 {
		t.Fatal("the stub was invoked on another app's token")
	}

	// A token carrying B's audience but A's app key: the audience match is
	// not enough; the app key must be B's own.
	forgedAud := env.runtime.Mint(t, appB, "skills.status", func(claims map[string]any) {
		claims["app"] = core.AppKey(appA.Issuer)
	})
	forged := env.do(http.MethodPost, hostB, hostB, statusPath, forgedAud)
	refused(t, forged)

	if atB.Body.String() != forged.Body.String() {
		t.Fatalf("the two refusals differ: %q versus %q", atB.Body.String(), forged.Body.String())
	}

	// B's own token still works at B.
	own := env.do(http.MethodPost, hostB, hostB, statusPath, env.runtime.Mint(t, appB, "skills.status", nil))
	if own.Code != http.StatusOK {
		t.Fatalf("B's own token: status = %d; want 200", own.Code)
	}
}

// The audience is bound to the app's configuration (contract §2.5): a token
// for this app — signed by the app's pinned deployment, carrying the app's
// own app key, a valid scope, runtime actor and lifetime — is still refused
// when its aud names anyone else. The verifier compares against the app's
// configured SkillsAudience and never against the token's own claim, so a
// correctly signed token for the same app but the wrong audience gets
// nowhere.
func TestWrongAudienceRefused(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, ratelimit.Defaults)
	appA, appB := env.app(t, "appa"), env.app(t, "appb")

	// Another app's real configured audience, an audience no app
	// configures, and no audience at all.
	for _, audience := range []string{appB.SkillsAudience, "https://skills.elsewhere.example", ""} {
		token := env.runtime.Mint(t, appA, "skills.status", func(claims map[string]any) {
			claims["aud"] = audience
		})
		refused(t, env.do(http.MethodPost, hostA, hostA, statusPath, token))
	}
	if env.rpc.count() != 0 {
		t.Fatal("the stub was invoked on a token with a wrong audience")
	}

	// The same minter with the app's own audience is still accepted, so
	// the refusals above are the audience's alone.
	if got := env.do(http.MethodPost, hostA, hostA, statusPath, env.mintedStatus(t, "appa")); got.Code != http.StatusOK {
		t.Fatalf("appa's own audience: status = %d; want 200", got.Code)
	}
}

func TestUnknownDeploymentRefused(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, ratelimit.Defaults)
	token := env.rogue.Mint(t, env.app(t, "appa"), "skills.status", nil)

	recorder := env.do(http.MethodPost, hostA, hostA, statusPath, token)
	refused(t, recorder)
	if env.rpc.count() != 0 {
		t.Fatal("the stub was invoked on a token from an unpinned deployment")
	}
}

// APP-1..3: the app claim is required, must be this app's own key, and is
// never the issuer URL.
func TestCallTokenAppClaim(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, ratelimit.Defaults)
	appA, appB := env.app(t, "appa"), env.app(t, "appb")

	cases := []struct {
		name   string
		mutate func(claims map[string]any)
	}{
		{
			name:   "missing app",
			mutate: func(claims map[string]any) { delete(claims, "app") },
		},
		{
			name: "another issuer's app key",
			mutate: func(claims map[string]any) {
				claims["app"] = core.AppKey(appB.Issuer)
			},
		},
		{
			name:   "the issuer URL in the app claim's place",
			mutate: func(claims map[string]any) { claims["app"] = appA.Issuer },
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			token := env.runtime.Mint(t, appA, "skills.status", testCase.mutate)
			refused(t, env.do(http.MethodPost, hostA, hostA, statusPath, token))
		})
	}
}

// ACT-1: the skills endpoints accept the runtime actor only.
func TestActKindSkillOrToolRefused(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, ratelimit.Defaults)

	skill := env.runtime.Mint(t, env.app(t, "appa"), "skills.status", func(claims map[string]any) {
		claims["act"] = map[string]any{
			"kind": "skill", "name": "org/invoice-reader", "hash": "sha256:" + sixtyFourHex,
		}
	})
	refused(t, env.do(http.MethodPost, hostA, hostA, statusPath, skill))

	tool := env.runtime.Mint(t, env.app(t, "appa"), "skills.status", func(claims map[string]any) {
		claims["act"] = map[string]any{"kind": "tool", "name": "org/invoice-reader", "hash": ""}
	})
	refused(t, env.do(http.MethodPost, hostA, hostA, statusPath, tool))
	if env.rpc.count() != 0 {
		t.Fatal("the stub was invoked on a token with a non-runtime actor")
	}
}

// AUD-5 (the skills rows): all three skills scopes accept act runtime, at the
// route their scope belongs to.
func TestSkillsScopesAcceptRuntimeOnly(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, ratelimit.Defaults)
	appA := env.app(t, "appa")

	status := env.runtime.Mint(t, appA, "skills.status", nil)
	if got := env.do(http.MethodPost, hostA, hostA, statusPath, status); got.Code != http.StatusOK {
		t.Fatalf("GetStatus with a skills.status token: status = %d; want 200", got.Code)
	}
	if env.rpc.count() != 1 {
		t.Fatalf("the stub saw %d calls; want 1", env.rpc.count())
	}
	call := env.rpc.last()
	if call.Host.App.Name != "appa" || call.Claims.Tenant == "" || call.Claims.Sub == "" ||
		call.Claims.MJTI == "" || call.Claims.Thread == "" || call.Claims.Scope != "skills.status" {
		t.Fatalf("verified call = %+v; want appa's host and the token's claims", call)
	}
	if !requestIDPattern.MatchString(call.RequestID) {
		t.Fatalf("call request id = %q; want 32 lowercase hex characters", call.RequestID)
	}

	suggested := env.do(http.MethodPost, hostA, hostA,
		"/app.skills.v1.SkillDelivery/GetSuggestedSkills",
		env.runtime.Mint(t, appA, "skills.status", nil))
	if suggested.Code != http.StatusOK {
		t.Fatalf("GetSuggestedSkills with a skills.status token: status = %d; want 200", suggested.Code)
	}

	search := env.runtime.Mint(t, appA, "skills.search", nil)
	if got := env.do(http.MethodPost, hostA, hostA, searchPath, search); got.Code != http.StatusOK {
		t.Fatalf("SearchSkills with a skills.search token: status = %d; want 200", got.Code)
	}

	fetch := env.runtime.Mint(t, appA, "skills.fetch", nil)
	bundlePath := "/skills/v1/bundles/org%2Fdemo/sha256:" + sixtyFourHex
	if got := env.do(http.MethodGet, hostA, hostA, bundlePath, fetch); got.Code != http.StatusOK {
		t.Fatalf("bundle GET with a skills.fetch token: status = %d; want 200", got.Code)
	}
	if env.bundle.count() != 1 {
		t.Fatalf("the bundle stub saw %d calls; want 1", env.bundle.count())
	}
}

// TGW-11 (part): the tool tokens are refused at the §2.5 endpoints.
func TestToolTokenRefusedAtSkills(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, ratelimit.Defaults)
	appA := env.app(t, "appa")

	toolHeader, toolClaims := env.runtime.TokenParts(t, appA, "org/invoice-tool", nil)
	toolHeader["typ"] = "runtime-tool+jwt"
	toolClaims["act"] = map[string]any{"kind": "tool", "name": "org/invoice-tool", "hash": ""}
	toolClaims["args"] = "sha256:" + sixtyFourHex
	toolClaims["label"] = map[string]any{"level": "public"}
	refused(t, env.do(http.MethodPost, hostA, hostA, statusPath, env.runtime.Sign(t, toolHeader, toolClaims)))

	listHeader, listClaims := env.runtime.TokenParts(t, appA, "tools/list", nil)
	listHeader["typ"] = "runtime-tool-list+jwt"
	listClaims["act"] = map[string]any{"kind": "runtime", "name": "toolgw", "hash": ""}
	refused(t, env.do(http.MethodPost, hostA, hostA, statusPath, env.runtime.Sign(t, listHeader, listClaims)))
	if env.rpc.count() != 0 {
		t.Fatal("the stub was invoked on a tool token")
	}
}

// LIF-2: a 60-second lifetime is accepted, 61 seconds is refused.
func TestCallLifetime60vs61(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, ratelimit.Defaults)
	appA := env.app(t, "appa")

	sixty := env.runtime.Mint(t, appA, "skills.status", func(claims map[string]any) {
		claims["exp"] = claims["iat"].(int64) + 60
	})
	if got := env.do(http.MethodPost, hostA, hostA, statusPath, sixty); got.Code != http.StatusOK {
		t.Fatalf("60-second lifetime: status = %d; want 200", got.Code)
	}

	sixtyOne := env.runtime.Mint(t, appA, "skills.status", func(claims map[string]any) {
		claims["exp"] = claims["iat"].(int64) + 61
	})
	refused(t, env.do(http.MethodPost, hostA, hostA, statusPath, sixtyOne))
}

// SIZE-1/SIZE-2: a 2,048-byte token is accepted, 2,049 is refused. The ids
// and audience are padded to the contract's 128-character bound and the
// space and jti lengths are tuned, keeping every claim valid. Not every
// deployment id length can reach a given byte count (base64url grows in
// steps whose residues mod 4 depend on the fixed parts), so a few lengths
// are tried until one mints both sizes.
func TestTokenSize2048vs2049(t *testing.T) {
	t.Parallel()

	audience := strings.Repeat("a", 128)
	mintSized := func(runtime *apphosttest.Runtime, app config.App, size int) (string, bool) {
		for spaceLen := 64; spaceLen <= 128; spaceLen++ {
			for jtiLen := 1; jtiLen <= 128; jtiLen++ {
				space, jti := spaceLen, jtiLen
				token := runtime.Mint(t, app, "skills.status", func(claims map[string]any) {
					for _, field := range []string{"sub", "tenant", "thread", "mjti"} {
						claims[field] = strings.Repeat("x", 128)
					}
					claims["agent"] = "ag_01ARZ3NDEKTSV4RRFFQ69G5FAV"
					claims["grant"] = "gr_01ARZ3NDEKTSV4RRFFQ69G5FAV"
					claims["space"] = strings.Repeat("x", space)
					claims["jti"] = strings.Repeat("x", jti)
				})
				if len(token) == size {
					return token, true
				}
			}
		}
		return "", false
	}

	for _, deploymentLen := range []int{116, 118, 119, 120, 122} {
		runtime := apphosttest.NewRuntime(t, strings.Repeat("d", deploymentLen))
		// Mint from the same fixed clock the environment's verifier uses;
		// newEnv would set it too, but the tokens are minted first.
		runtime.Now = func() time.Time { return testStart }
		app := testApp(t, "appsize", "https://s.apphost.example.eu", audience, runtime)
		at2048, ok2048 := mintSized(runtime, app, 2048)
		at2049, ok2049 := mintSized(runtime, app, 2049)
		if !ok2048 || !ok2049 {
			continue
		}
		env := newEnv(t, ratelimit.Defaults, nil, []config.App{app}, runtime)
		host := "s.apphost.example.eu"
		if got := env.do(http.MethodPost, host, host, statusPath, at2048); got.Code != http.StatusOK {
			t.Fatalf("2,048-byte token: status = %d; want 200", got.Code)
		}
		refused(t, env.do(http.MethodPost, host, host, statusPath, at2049))
		return
	}
	t.Fatal("no deployment id length could mint valid tokens of exactly 2,048 and 2,049 bytes")
}

// ALG-1: none, HS256 and RS256 are refused, whatever they carry.
func TestAlgsRefused(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, ratelimit.Defaults)
	appA := env.app(t, "appa")

	noneHeader, noneClaims := env.runtime.TokenParts(t, appA, "skills.status", nil)
	noneHeader["alg"] = "none"
	signed := env.runtime.Sign(t, noneHeader, noneClaims)
	unsigned := strings.Split(signed, ".")[0] + "." + strings.Split(signed, ".")[1] + "."
	refused(t, env.do(http.MethodPost, hostA, hostA, statusPath, unsigned))

	hmacHeader, hmacClaims := env.runtime.TokenParts(t, appA, "skills.status", nil)
	hmacHeader["alg"] = "HS256"
	hmacToken := signHS256(t, hmacHeader, hmacClaims)
	refused(t, env.do(http.MethodPost, hostA, hostA, statusPath, hmacToken))

	rsaHeader, rsaClaims := env.runtime.TokenParts(t, appA, "skills.status", nil)
	rsaHeader["alg"] = "RS256"
	rsaToken := signRS256(t, rsaHeader, rsaClaims)
	refused(t, env.do(http.MethodPost, hostA, hostA, statusPath, rsaToken))
	if env.rpc.count() != 0 {
		t.Fatal("the stub was invoked on a token with a refused algorithm")
	}
}

func compactJSON(t *testing.T, value map[string]any) []byte {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return encoded
}

func signingInput(t *testing.T, header, claims map[string]any) string {
	t.Helper()
	return base64.RawURLEncoding.EncodeToString(compactJSON(t, header)) + "." +
		base64.RawURLEncoding.EncodeToString(compactJSON(t, claims))
}

func signHS256(t *testing.T, header, claims map[string]any) string {
	t.Helper()
	input := signingInput(t, header, claims)
	mac := hmac.New(sha256.New, []byte("attacker-secret"))
	mac.Write([]byte(input))
	return input + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func signRS256(t *testing.T, header, claims map[string]any) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	input := signingInput(t, header, claims)
	digest := sha256.Sum256([]byte(input))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatalf("sign with RSA: %v", err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(signature)
}

// ALG-2: jku, x5u, x5c and jwk have no effect. A valid token carrying one is
// still accepted, and an attacker key advertised through them is still
// refused: only the pinned JWKS key is ever used.
func TestJWKHeadersIgnored(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, ratelimit.Defaults)
	appA := env.app(t, "appa")

	t.Run("a valid token with a junk jku is still accepted", func(t *testing.T) {
		header, claims := env.runtime.TokenParts(t, appA, "skills.status", nil)
		header["jku"] = "https://attacker.example/jwks.json"
		token := env.runtime.Sign(t, header, claims)
		if got := env.do(http.MethodPost, hostA, hostA, statusPath, token); got.Code != http.StatusOK {
			t.Fatalf("status = %d; want 200: the pinned key verified the token", got.Code)
		}
	})

	// One attacker key, advertised every way a header can point at a key.
	attackerPub, attackerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate attacker key: %v", err)
	}
	realKid := env.runtime.JWK()["kid"].(string)
	attackerJWK := map[string]any{
		"kty": "OKP", "crv": "Ed25519", "kid": realKid, "alg": "EdDSA", "use": "sig",
		"x": base64.RawURLEncoding.EncodeToString(attackerPub),
	}
	attackerJWKS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{attackerJWK}})
	}))
	t.Cleanup(attackerJWKS.Close)

	certTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "attacker"},
		NotBefore:    testStart.Add(-time.Hour),
		NotAfter:     testStart.Add(time.Hour),
	}
	certDER, err := x509.CreateCertificate(rand.Reader, certTemplate, certTemplate, attackerPub, attackerPriv)
	if err != nil {
		t.Fatalf("create attacker certificate: %v", err)
	}

	attackerToken := func(header map[string]any) string {
		_, claims := env.runtime.TokenParts(t, appA, "skills.status", nil)
		input := base64.RawURLEncoding.EncodeToString(compactJSON(t, header)) + "." +
			base64.RawURLEncoding.EncodeToString(compactJSON(t, claims))
		return input + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(attackerPriv, []byte(input)))
	}

	cases := []struct {
		name   string
		header map[string]any
	}{
		{
			name:   "jku pointing at the attacker's JWKS",
			header: map[string]any{"alg": "EdDSA", "typ": "runtime-call+jwt", "kid": realKid, "jku": attackerJWKS.URL},
		},
		{
			name:   "x5u pointing at the attacker's JWKS",
			header: map[string]any{"alg": "EdDSA", "typ": "runtime-call+jwt", "kid": realKid, "x5u": attackerJWKS.URL},
		},
		{
			name:   "jwk carrying the attacker's key",
			header: map[string]any{"alg": "EdDSA", "typ": "runtime-call+jwt", "kid": realKid, "jwk": attackerJWK},
		},
		{
			name: "x5c carrying the attacker's certificate",
			header: map[string]any{
				"alg": "EdDSA", "typ": "runtime-call+jwt", "kid": realKid,
				"x5c": []string{base64.StdEncoding.EncodeToString(certDER)},
			},
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			refused(t, env.do(http.MethodPost, hostA, hostA, statusPath, attackerToken(testCase.header)))
		})
	}
	if env.rpc.count() != 1 { // the accepted junk-jku call only
		t.Fatalf("the stub saw %d calls; want the one accepted token", env.rpc.count())
	}
}

func TestScopeMustMatchMethod(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, ratelimit.Defaults)
	appA := env.app(t, "appa")

	searchToken := env.runtime.Mint(t, appA, "skills.search", nil)
	refused(t, env.do(http.MethodPost, hostA, hostA, statusPath, searchToken))

	statusToken := env.runtime.Mint(t, appA, "skills.status", nil)
	refused(t, env.do(http.MethodPost, hostA, hostA, searchPath, statusToken))

	fetchToken := env.runtime.Mint(t, appA, "skills.fetch", nil)
	refused(t, env.do(http.MethodPost, hostA, hostA, statusPath, fetchToken))
	if env.rpc.count() != 0 {
		t.Fatal("the stub was invoked on a token with the wrong scope for the method")
	}
}
