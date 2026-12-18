package appauth_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"gopkg.in/yaml.v3"

	"github.com/laenenai/agent-runtime/internal/appauth"
)

const (
	typSettings = "app-thread-settings+jwt"
	typMessage  = "app-message+jwt"
	typApproval = "app-approval+jwt"
	typControl  = "app-control+jwt"

	deploymentID = "agent-runtime:test"
	issuerID     = "https://app.example"
)

var allTyps = []string{typSettings, typMessage, typApproval, typControl}

// testIssuer is one ES256 key and the kid its JWKS publishes.
type testIssuer struct {
	key *ecdsa.PrivateKey
	kid string
}

func newTestIssuer(t *testing.T) *testIssuer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ES256 key: %v", err)
	}
	thumb, err := (&jose.JSONWebKey{Key: &key.PublicKey}).Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatalf("thumbprint: %v", err)
	}
	return &testIssuer{key: key, kid: base64.RawURLEncoding.EncodeToString(thumb)}
}

func (i *testIssuer) jwks(t *testing.T) []byte {
	t.Helper()
	data, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
		Key:       &i.key.PublicKey,
		KeyID:     i.kid,
		Algorithm: string(jose.ES256),
		Use:       "sig",
	}}})
	if err != nil {
		t.Fatalf("marshal jwks: %v", err)
	}
	return data
}

// mint signs claims with this issuer's key, using kid and typ in the header.
func (i *testIssuer) mint(t *testing.T, typ, kid string, claims map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	opts := (&jose.SignerOptions{}).WithType(jose.ContentType(typ)).WithHeader("kid", kid)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: i.key}, opts)
	if err != nil {
		t.Fatalf("new signer: %v", err)
	}
	obj, err := signer.Sign(payload)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	raw, err := obj.CompactSerialize()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	return raw
}

// signHeader signs a token whose protected header and payload are given as raw
// JSON, so a test can put duplicate members or an arbitrary alg in it.
func (i *testIssuer) signHeader(t *testing.T, header, payload string, sig []byte) string {
	t.Helper()
	h := base64.RawURLEncoding.EncodeToString([]byte(header))
	p := base64.RawURLEncoding.EncodeToString([]byte(payload))
	input := h + "." + p
	if sig == nil {
		sig = i.es256(t, []byte(input))
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func (i *testIssuer) es256(t *testing.T, input []byte) []byte {
	t.Helper()
	digest := sha256.Sum256(input)
	r, s, err := ecdsa.Sign(rand.Reader, i.key, digest[:])
	if err != nil {
		t.Fatalf("ecdsa sign: %v", err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return sig
}

// jwksServer publishes one key set, which a test can replace, and counts every
// request. down makes it answer 500 so a test can exercise a refresh failure.
type jwksServer struct {
	srv    *httptest.Server
	hits   atomic.Int64
	status atomic.Int64
	data   atomic.Value // []byte
}

func newJWKS(t *testing.T, data []byte) *jwksServer {
	t.Helper()
	s := &jwksServer{}
	s.data.Store(data)
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		s.hits.Add(1)
		if code := s.status.Load(); code != 0 {
			w.WriteHeader(int(code))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(s.data.Load().([]byte))
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *jwksServer) URL() string { return s.srv.URL }

func (s *jwksServer) set(data []byte) { s.data.Store(data) }

func (s *jwksServer) down() { s.status.Store(http.StatusInternalServerError) }

type issuerConfig struct {
	Iss              string                                  `yaml:"iss"`
	Name             string                                  `yaml:"name,omitempty"`
	LiteLLMKeyRef    string                                  `yaml:"litellm_key_ref,omitempty"`
	JWKSURL          string                                  `yaml:"jwks_url"`
	ClientCertSHA256 string                                  `yaml:"client_cert_sha256,omitempty"`
	Dev              bool                                    `yaml:"dev,omitempty"`
	Quotas           *appauth.Quotas                         `yaml:"quotas,omitempty"`
	SkillsDir        string                                  `yaml:"skills_dir,omitempty"`
	DefaultTools     []string                                `yaml:"default_tools,omitempty"`
	Capabilities     map[appauth.Capability]appauth.Endpoint `yaml:"capabilities,omitempty"`
}

type registryConfig struct {
	DeploymentID string         `yaml:"deployment_id"`
	Issuers      []issuerConfig `yaml:"issuers"`
}

func writeRegistryFile(t *testing.T, cfg registryConfig) string {
	t.Helper()
	for i := range cfg.Issuers {
		if cfg.Issuers[i].Name == "" {
			cfg.Issuers[i].Name = fmt.Sprintf("app-%d", i)
		}
	}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	path := filepath.Join(t.TempDir(), "issuers.yaml")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

// newRegistry builds a non-production registry pinned to serverURL.
func newRegistry(t *testing.T, serverURL string) *appauth.Registry {
	t.Helper()
	path := writeRegistryFile(t, registryConfig{
		DeploymentID: deploymentID,
		Issuers:      []issuerConfig{{Iss: issuerID, JWKSURL: serverURL}},
	})
	r, err := appauth.LoadIssuers(path, false)
	if err != nil {
		t.Fatalf("LoadIssuers: %v", err)
	}
	return r
}

// claimsFor builds the claims every App-signed object carries, with an exp only
// when life is positive.
func claimsFor(iss, aud string, iat time.Time, life time.Duration) map[string]any {
	c := map[string]any{"iss": iss, "aud": aud, "iat": iat.Unix()}
	if life > 0 {
		c["exp"] = iat.Add(life).Unix()
	}
	return c
}

func requireRefused(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, appauth.ErrRefused) {
		t.Fatalf("error = %v, want errors.Is(err, ErrRefused)", err)
	}
}

// randomKid returns a kid the issuer's JWKS cannot contain.
func randomKid(t *testing.T) string {
	t.Helper()
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatalf("random kid: %v", err)
	}
	return hex.EncodeToString(b[:])
}

func jsonHeader(t *testing.T, header map[string]any) string {
	t.Helper()
	data, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	return string(data)
}

func jsonPayload(t *testing.T, claims map[string]any) string {
	t.Helper()
	data, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	return string(data)
}

func TestAlgRefused(t *testing.T) {
	t.Parallel()
	iss := newTestIssuer(t)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	edPub, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate Ed25519 key: %v", err)
	}
	// The pinned JWKS deliberately publishes an RSA and an Ed25519 key under
	// the token's kid as well. A verifier that trusts the header's alg instead
	// of an ES256 allowlist would accept them; only the allowlist refuses.
	keys := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: &iss.key.PublicKey, KeyID: iss.kid, Algorithm: string(jose.ES256), Use: "sig"},
		{Key: &rsaKey.PublicKey, KeyID: iss.kid, Algorithm: string(jose.RS256), Use: "sig"},
		{Key: edPub, KeyID: iss.kid, Algorithm: string(jose.EdDSA), Use: "sig"},
	}}
	jwks, err := json.Marshal(keys)
	if err != nil {
		t.Fatalf("marshal jwks: %v", err)
	}
	srv := newJWKS(t, jwks)
	r := newRegistry(t, srv.URL())
	now := time.Now().UTC().Truncate(time.Second)
	payload := jsonPayload(t, claimsFor(issuerID, deploymentID, now, 900*time.Second))

	hmacKey := []byte("a symmetric key the verifier must never accept")

	table := []struct {
		name string
		alg  string
		sign func(input []byte) []byte
	}{
		{
			name: "none",
			alg:  "none",
			sign: func([]byte) []byte { return []byte{} },
		},
		{
			name: "HS256",
			alg:  "HS256",
			sign: func(input []byte) []byte {
				mac := hmac.New(sha256.New, hmacKey)
				mac.Write(input)
				return mac.Sum(nil)
			},
		},
		{
			name: "RS256",
			alg:  "RS256",
			sign: func(input []byte) []byte {
				digest := sha256.Sum256(input)
				sig, err := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, digest[:])
				if err != nil {
					t.Fatalf("rsa sign: %v", err)
				}
				return sig
			},
		},
		{
			name: "EdDSA",
			alg:  "EdDSA",
			sign: func(input []byte) []byte { return ed25519.Sign(edKey, input) },
		},
	}

	for _, tc := range table {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			header := jsonHeader(t, map[string]any{"alg": tc.alg, "typ": typMessage, "kid": iss.kid})
			input := base64.RawURLEncoding.EncodeToString([]byte(header)) + "." +
				base64.RawURLEncoding.EncodeToString([]byte(payload))
			raw := input + "." + base64.RawURLEncoding.EncodeToString(tc.sign([]byte(input)))
			_, _, err := r.Verify(context.Background(), raw, typMessage, 900*time.Second, now)
			requireRefused(t, err)
		})
	}
}

func TestHeaderKeysIgnored(t *testing.T) {
	t.Parallel()
	pinned := newTestIssuer(t)
	attacker := newTestIssuer(t)
	pinnedJWKS := newJWKS(t, pinned.jwks(t))
	attackerJWKS := newJWKS(t, attacker.jwks(t))
	r := newRegistry(t, pinnedJWKS.URL())
	now := time.Now().UTC().Truncate(time.Second)
	payload := jsonPayload(t, claimsFor(issuerID, deploymentID, now, 900*time.Second))

	// A token the pinned key signed is accepted even when its header names an
	// attacker-controlled jku: the header is ignored, not followed.
	header := jsonHeader(t, map[string]any{
		"alg": "ES256", "typ": typMessage, "kid": pinned.kid, "jku": attackerJWKS.URL(),
	})
	raw := pinned.signHeader(t, header, payload, nil)
	if _, _, err := r.Verify(context.Background(), raw, typMessage, 900*time.Second, now); err != nil {
		t.Fatalf("Verify with an ignored jku: %v, want success", err)
	}

	// A token the attacker signed is refused: naming their JWKS in jku does not
	// make it a source of trust.
	header = jsonHeader(t, map[string]any{
		"alg": "ES256", "typ": typMessage, "kid": attacker.kid, "jku": attackerJWKS.URL(),
	})
	raw = attacker.signHeader(t, header, payload, nil)
	if _, _, err := r.Verify(context.Background(), raw, typMessage, 900*time.Second, now); !errors.Is(err, appauth.ErrRefused) {
		t.Fatalf("Verify with an attacker jku: %v, want ErrRefused", err)
	}
	if attackerJWKS.hits.Load() != 0 {
		t.Fatalf("attacker JWKS was fetched %d times, want 0", attackerJWKS.hits.Load())
	}
}

// TestHeaderKeySourcesIgnored extends TestHeaderKeysIgnored to the other key
// sources a JOSE header can name: x5u, x5c and jwk (conformance ALG-2). Each is
// ignored: the pinned key's token is accepted with it, and an attacker's token
// that embeds or points at the attacker's own key is refused.
func TestHeaderKeySourcesIgnored(t *testing.T) {
	t.Parallel()
	pinned := newTestIssuer(t)
	attacker := newTestIssuer(t)
	pinnedJWKS := newJWKS(t, pinned.jwks(t))
	attackerJWKS := newJWKS(t, attacker.jwks(t))
	r := newRegistry(t, pinnedJWKS.URL())
	now := time.Now().UTC().Truncate(time.Second)
	payload := jsonPayload(t, claimsFor(issuerID, deploymentID, now, 900*time.Second))

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "attacker"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &attacker.key.PublicKey, attacker.key)
	if err != nil {
		t.Fatalf("create attacker certificate: %v", err)
	}
	attackerJWK := jose.JSONWebKey{Key: &attacker.key.PublicKey, KeyID: attacker.kid, Algorithm: string(jose.ES256), Use: "sig"}

	sources := map[string]any{
		"x5u": attackerJWKS.URL(),
		"x5c": []string{base64.StdEncoding.EncodeToString(der)},
		"jwk": attackerJWK,
	}
	for name, value := range sources {
		// Not parallel: the x5u fetch count below must see every subtest.
		t.Run(name, func(t *testing.T) {
			header := jsonHeader(t, map[string]any{"alg": "ES256", "typ": typMessage, "kid": pinned.kid, name: value})
			raw := pinned.signHeader(t, header, payload, nil)
			if _, _, err := r.Verify(context.Background(), raw, typMessage, 900*time.Second, now); err != nil {
				t.Fatalf("Verify a pinned-key token with an ignored %s: %v, want success", name, err)
			}

			for _, kid := range []string{attacker.kid, pinned.kid} {
				header := jsonHeader(t, map[string]any{"alg": "ES256", "typ": typMessage, "kid": kid, name: value})
				raw := attacker.signHeader(t, header, payload, nil)
				if _, _, err := r.Verify(context.Background(), raw, typMessage, 900*time.Second, now); !errors.Is(err, appauth.ErrRefused) {
					t.Fatalf("Verify an attacker token with %s and kid %q: %v, want ErrRefused", name, kid, err)
				}
			}
		})
	}
	if attackerJWKS.hits.Load() != 0 {
		t.Fatalf("attacker x5u was fetched %d times, want 0", attackerJWKS.hits.Load())
	}
}

func TestCritRefused(t *testing.T) {
	t.Parallel()
	iss := newTestIssuer(t)
	srv := newJWKS(t, iss.jwks(t))
	r := newRegistry(t, srv.URL())
	now := time.Now().UTC().Truncate(time.Second)
	payload := jsonPayload(t, claimsFor(issuerID, deploymentID, now, 900*time.Second))

	header := jsonHeader(t, map[string]any{
		"alg": "ES256", "typ": typMessage, "kid": iss.kid,
		"crit": []string{"b64"}, "b64": true,
	})
	raw := iss.signHeader(t, header, payload, nil)
	_, _, err := r.Verify(context.Background(), raw, typMessage, 900*time.Second, now)
	requireRefused(t, err)
}

func TestTypConfusion(t *testing.T) {
	t.Parallel()
	iss := newTestIssuer(t)
	srv := newJWKS(t, iss.jwks(t))
	r := newRegistry(t, srv.URL())
	now := time.Now().UTC().Truncate(time.Second)

	maxLife := map[string]time.Duration{
		typSettings: 0,
		typMessage:  900 * time.Second,
		typApproval: 300 * time.Second,
		typControl:  300 * time.Second,
	}

	for _, expected := range allTyps {
		for _, actual := range allTyps {
			if expected == actual {
				continue
			}
			t.Run(expected+"_as_"+actual, func(t *testing.T) {
				t.Parallel()
				claims := claimsFor(issuerID, deploymentID, now, maxLife[expected])
				raw := iss.mint(t, actual, iss.kid, claims)
				_, _, err := r.Verify(context.Background(), raw, expected, maxLife[expected], now)
				requireRefused(t, err)
			})
		}
	}
}

// TestOldTypRefused proves the former kin-… typ values are no longer aliases:
// each is refused, and the refusal is byte-identical to the refusal of a typ
// that was never valid (conformance CUT-1).
func TestOldTypRefused(t *testing.T) {
	t.Parallel()
	iss := newTestIssuer(t)
	srv := newJWKS(t, iss.jwks(t))
	r := newRegistry(t, srv.URL())
	now := time.Now().UTC().Truncate(time.Second)

	unknown := iss.mint(t, "never-a-known-typ+jwt", iss.kid,
		claimsFor(issuerID, deploymentID, now, 0))
	_, _, unknownErr := r.Verify(context.Background(), unknown, typSettings, 0, now)
	requireRefused(t, unknownErr)
	unknownBytes := []byte(unknownErr.Error())

	former := []struct {
		name     string
		typ      string
		expected string
		life     time.Duration
	}{
		{"thread_settings", "kin-thread-settings+jwt", typSettings, 0},
		{"message", "kin-message+jwt", typMessage, 900 * time.Second},
		{"approval", "kin-approval+jwt", typApproval, 300 * time.Second},
		{"control", "kin-control+jwt", typControl, 300 * time.Second},
		{"watch", "kin-watch+jwt", "app-watch+jwt", 60 * time.Second},
		{"connect", "kin-connect+jwt", "app-connect+jwt", 60 * time.Second},
		{"connect_confirm", "kin-connect-confirm+jwt", "app-connect-confirm+jwt", 300 * time.Second},
		{"connection", "kin-connection+jwt", "app-connection+jwt", 0},
		{"job", "kin-job+jwt", "app-job+jwt", 0},
	}
	for _, tc := range former {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			raw := iss.mint(t, tc.typ, iss.kid, claimsFor(issuerID, deploymentID, now, tc.life))
			_, _, err := r.Verify(context.Background(), raw, tc.expected, tc.life, now)
			requireRefused(t, err)
			if got := []byte(err.Error()); string(got) != string(unknownBytes) {
				t.Fatalf("error = %q, want byte-identical to an unknown typ %q", got, unknownBytes)
			}
		})
	}
}

func TestAudMustBeDeployment(t *testing.T) {
	t.Parallel()
	iss := newTestIssuer(t)
	srv := newJWKS(t, iss.jwks(t))
	r := newRegistry(t, srv.URL())
	now := time.Now().UTC().Truncate(time.Second)

	other := iss.mint(t, typMessage, iss.kid,
		claimsFor(issuerID, "agent-runtime:other", now, 900*time.Second))
	if _, _, err := r.Verify(context.Background(), other, typMessage, 900*time.Second, now); !errors.Is(err, appauth.ErrRefused) {
		t.Fatalf("Verify with another deployment's aud: %v, want ErrRefused", err)
	}

	own := iss.mint(t, typMessage, iss.kid,
		claimsFor(issuerID, deploymentID, now, 900*time.Second))
	if _, gotIss, err := r.Verify(context.Background(), own, typMessage, 900*time.Second, now); err != nil {
		t.Fatalf("Verify with this deployment's aud: %v, want success", err)
	} else if gotIss.Iss != issuerID {
		t.Fatalf("issuer = %q, want %q", gotIss.Iss, issuerID)
	}
}

func TestAudArrayRefused(t *testing.T) {
	t.Parallel()
	iss := newTestIssuer(t)
	srv := newJWKS(t, iss.jwks(t))
	r := newRegistry(t, srv.URL())
	now := time.Now().UTC().Truncate(time.Second)

	// The contract makes aud exactly the deployment id, so an array containing
	// it is not the same claim and is refused.
	claims := claimsFor(issuerID, deploymentID, now, 900*time.Second)
	claims["aud"] = []string{deploymentID}
	raw := iss.mint(t, typMessage, iss.kid, claims)
	_, _, err := r.Verify(context.Background(), raw, typMessage, 900*time.Second, now)
	requireRefused(t, err)
}

func TestLifetimeEdges(t *testing.T) {
	t.Parallel()
	iss := newTestIssuer(t)
	srv := newJWKS(t, iss.jwks(t))
	r := newRegistry(t, srv.URL())
	now := time.Now().UTC().Truncate(time.Second)

	table := []struct {
		name     string
		iatShift time.Duration
		life     time.Duration
		refused  bool
	}{
		{name: "iat_at_leeway", iatShift: appauth.Leeway, life: 60 * time.Second},
		{name: "iat_past_leeway", iatShift: appauth.Leeway + time.Second, life: 60 * time.Second, refused: true},
		{name: "life_at_max", life: 900 * time.Second},
		{name: "life_past_max", life: 901 * time.Second, refused: true},
	}

	for _, tc := range table {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			claims := claimsFor(issuerID, deploymentID, now.Add(tc.iatShift), tc.life)
			raw := iss.mint(t, typMessage, iss.kid, claims)
			_, _, err := r.Verify(context.Background(), raw, typMessage, 900*time.Second, now)
			if tc.refused {
				requireRefused(t, err)
				return
			}
			if err != nil {
				t.Fatalf("Verify: %v, want success", err)
			}
		})
	}
}

func TestNoExpForSettings(t *testing.T) {
	t.Parallel()
	iss := newTestIssuer(t)
	srv := newJWKS(t, iss.jwks(t))
	r := newRegistry(t, srv.URL())
	now := time.Now().UTC().Truncate(time.Second)

	claims := claimsFor(issuerID, deploymentID, now, 0)
	raw := iss.mint(t, typSettings, iss.kid, claims)
	if _, _, err := r.Verify(context.Background(), raw, typSettings, 0, now); err != nil {
		t.Fatalf("Verify a settings document without exp: %v, want success", err)
	}

	claims["exp"] = now.Add(300 * time.Second).Unix()
	raw = iss.mint(t, typSettings, iss.kid, claims)
	_, _, err := r.Verify(context.Background(), raw, typSettings, 0, now)
	requireRefused(t, err)
}

// tokenOfSize mints a token whose compact encoding is exactly size bytes, by
// padding the payload with a member this verifier ignores. The ES256 signature
// is a fixed 64 bytes, so the encoded length moves predictably with the pad.
func tokenOfSize(t *testing.T, iss *testIssuer, typ string, life time.Duration, size int) string {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	build := func(pad int) string {
		claims := claimsFor(issuerID, deploymentID, now, life)
		claims["pad"] = strings.Repeat("x", pad)
		return iss.mint(t, typ, iss.kid, claims)
	}
	// Encoded length never decreases as the pad grows, so binary search for the
	// smallest pad that reaches size instead of signing size times.
	lo, hi := 0, size
	for lo < hi {
		mid := (lo + hi) / 2
		if len(build(mid)) < size {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	raw := build(lo)
	if len(raw) != size {
		t.Fatalf("could not build a %s token of %d bytes; nearest is %d", typ, size, len(raw))
	}
	return raw
}

func TestSizeCap(t *testing.T) {
	t.Parallel()
	iss := newTestIssuer(t)
	srv := newJWKS(t, iss.jwks(t))
	r := newRegistry(t, srv.URL())
	now := time.Now().UTC().Truncate(time.Second)

	t.Run("token_at_cap", func(t *testing.T) {
		t.Parallel()
		raw := tokenOfSize(t, iss, typMessage, 900*time.Second, appauth.MaxTokenBytes)
		if _, _, err := r.Verify(context.Background(), raw, typMessage, 900*time.Second, now); err != nil {
			t.Fatalf("Verify a %d-byte token: %v, want success", appauth.MaxTokenBytes, err)
		}
	})

	t.Run("token_over_cap", func(t *testing.T) {
		t.Parallel()
		raw := tokenOfSize(t, iss, typMessage, 900*time.Second, appauth.MaxTokenBytes+1)
		_, _, err := r.Verify(context.Background(), raw, typMessage, 900*time.Second, now)
		requireRefused(t, err)
	})

	t.Run("settings_at_cap", func(t *testing.T) {
		t.Parallel()
		raw := tokenOfSize(t, iss, typSettings, 0, appauth.MaxSettingsBytes)
		if _, _, err := r.Verify(context.Background(), raw, typSettings, 0, now); err != nil {
			t.Fatalf("Verify a %d-byte settings document: %v, want success", appauth.MaxSettingsBytes, err)
		}
	})

	t.Run("settings_over_cap", func(t *testing.T) {
		t.Parallel()
		// Base64 moves in 4-byte steps, so the first length above an attainable
		// cap may be cap+4 rather than cap+1. That is still over the cap.
		raw := tokenOfSize(t, iss, typSettings, 0, appauth.MaxSettingsBytes+4)
		_, _, err := r.Verify(context.Background(), raw, typSettings, 0, now)
		requireRefused(t, err)
	})
}

func TestDuplicateMembers(t *testing.T) {
	t.Parallel()
	iss := newTestIssuer(t)
	srv := newJWKS(t, iss.jwks(t))
	r := newRegistry(t, srv.URL())
	now := time.Now().UTC().Truncate(time.Second)
	goodHeader := jsonHeader(t, map[string]any{"alg": "ES256", "typ": typMessage, "kid": iss.kid})
	goodPayload := jsonPayload(t, claimsFor(issuerID, deploymentID, now, 900*time.Second))

	t.Run("header", func(t *testing.T) {
		t.Parallel()
		header := `{"alg":"ES256","typ":"` + typMessage + `","kid":"` + iss.kid + `","kid":"` + iss.kid + `"}`
		raw := iss.signHeader(t, header, goodPayload, nil)
		_, _, err := r.Verify(context.Background(), raw, typMessage, 900*time.Second, now)
		requireRefused(t, err)
	})

	t.Run("payload", func(t *testing.T) {
		t.Parallel()
		// Both iss values are the same, so a last-wins decoder would accept the
		// token: only duplicate detection can refuse it.
		payload := fmt.Sprintf(
			`{"iss":"%s","iss":"%s","aud":"%s","iat":%d,"exp":%d}`,
			issuerID, issuerID, deploymentID, now.Unix(), now.Add(900*time.Second).Unix())
		raw := iss.signHeader(t, goodHeader, payload, nil)
		_, _, err := r.Verify(context.Background(), raw, typMessage, 900*time.Second, now)
		requireRefused(t, err)
	})
}

func TestUnknownKidRefetchBounded(t *testing.T) {
	t.Parallel()
	iss := newTestIssuer(t)
	srv := newJWKS(t, iss.jwks(t))
	r := newRegistry(t, srv.URL())
	now := time.Now().UTC().Truncate(time.Second)

	for range 100 {
		claims := claimsFor(issuerID, deploymentID, now, 900*time.Second)
		raw := iss.mint(t, typMessage, randomKid(t), claims)
		_, _, err := r.Verify(context.Background(), raw, typMessage, 900*time.Second, now)
		requireRefused(t, err)
	}

	// One initial load plus at most one refresh in the 60 s window.
	if hits := srv.hits.Load(); hits > 2 {
		t.Fatalf("JWKS fetched %d times for 100 unknown kids, want at most 2", hits)
	}
}

func TestJWKSRefreshAfterTTL(t *testing.T) {
	t.Parallel()
	oldKey := newTestIssuer(t)
	newKey := newTestIssuer(t)
	srv := newJWKS(t, oldKey.jwks(t))
	r := newRegistry(t, srv.URL())
	base := time.Now().UTC().Truncate(time.Second)

	verify := func(iss *testIssuer, now time.Time) error {
		claims := claimsFor(issuerID, deploymentID, now, 900*time.Second)
		raw := iss.mint(t, typMessage, iss.kid, claims)
		_, _, err := r.Verify(context.Background(), raw, typMessage, 900*time.Second, now)
		return err
	}

	if err := verify(oldKey, base); err != nil {
		t.Fatalf("initial verify: %v, want success", err)
	}
	if err := verify(oldKey, base.Add(9*time.Minute)); err != nil {
		t.Fatalf("old key at 9 minutes: %v, want success", err)
	}

	// The issuer rotates its key set and removes the old key. Once the cache is
	// older than ten minutes it must be refetched, so the removed key stops
	// verifying.
	srv.set(newKey.jwks(t))
	requireRefused(t, verify(oldKey, base.Add(11*time.Minute)))

	if err := verify(newKey, base.Add(11*time.Minute)); err != nil {
		t.Fatalf("new key at 11 minutes: %v, want success", err)
	}
}

func TestJWKSStaleLimit(t *testing.T) {
	t.Parallel()
	iss := newTestIssuer(t)
	srv := newJWKS(t, iss.jwks(t))
	r := newRegistry(t, srv.URL())
	base := time.Now().UTC().Truncate(time.Second)

	verify := func(now time.Time) error {
		claims := claimsFor(issuerID, deploymentID, now, 900*time.Second)
		raw := iss.mint(t, typMessage, iss.kid, claims)
		_, _, err := r.Verify(context.Background(), raw, typMessage, 900*time.Second, now)
		return err
	}

	if err := verify(base); err != nil {
		t.Fatalf("initial verify: %v, want success", err)
	}

	// The endpoint is down. A failed refresh still serves the cached set until
	// it is an hour old; after that the verifier fails closed.
	srv.down()
	if err := verify(base.Add(59 * time.Minute)); err != nil {
		t.Fatalf("stale cache at 59 minutes: %v, want success", err)
	}
	requireRefused(t, verify(base.Add(61*time.Minute)))
}

func TestProductionRefusesDev(t *testing.T) {
	t.Parallel()
	path := writeRegistryFile(t, registryConfig{
		DeploymentID: deploymentID,
		Issuers: []issuerConfig{{
			Iss:              issuerID,
			JWKSURL:          "https://app.example/jwks.json",
			ClientCertSHA256: strings.Repeat("a", 64),
			Dev:              true,
		}},
	})

	if _, err := appauth.LoadIssuers(path, true); !errors.Is(err, appauth.ErrRefused) {
		t.Fatalf("LoadIssuers(production) with a dev issuer = %v, want ErrRefused", err)
	}
	if _, err := appauth.LoadIssuers(path, false); err != nil {
		t.Fatalf("LoadIssuers(development) with a dev issuer: %v, want success", err)
	}
}

func TestProductionRequiresPin(t *testing.T) {
	t.Parallel()
	path := writeRegistryFile(t, registryConfig{
		DeploymentID: deploymentID,
		Issuers: []issuerConfig{{
			Iss:     issuerID,
			JWKSURL: "https://app.example/jwks.json",
		}},
	})

	if _, err := appauth.LoadIssuers(path, true); !errors.Is(err, appauth.ErrRefused) {
		t.Fatalf("LoadIssuers(production) without a client-cert pin = %v, want ErrRefused", err)
	}
	if _, err := appauth.LoadIssuers(path, false); err != nil {
		t.Fatalf("LoadIssuers(development) without a pin: %v, want success", err)
	}
}

func TestHTTPJWKSRefused(t *testing.T) {
	t.Parallel()
	table := []struct {
		name    string
		jwksURL string
		refused bool
	}{
		{name: "https", jwksURL: "https://app.example/jwks.json"},
		{name: "http_public", jwksURL: "http://app.example/jwks.json", refused: true},
		{name: "http_public_subdomain", jwksURL: "http://localhost.evil.example/jwks.json", refused: true},
		{name: "http_loopback_v4", jwksURL: "http://127.0.0.1:8080/jwks.json"},
		{name: "http_loopback_v6", jwksURL: "http://[::1]:8080/jwks.json"},
		{name: "http_loopback_name", jwksURL: "http://localhost:8080/jwks.json"},
	}

	for _, tc := range table {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			path := writeRegistryFile(t, registryConfig{
				DeploymentID: deploymentID,
				Issuers: []issuerConfig{{
					Iss:     issuerID,
					JWKSURL: tc.jwksURL,
				}},
			})
			_, err := appauth.LoadIssuers(path, false)
			if tc.refused {
				requireRefused(t, err)
				return
			}
			if err != nil {
				t.Fatalf("LoadIssuers with %s: %v, want success", tc.jwksURL, err)
			}
		})
	}
}
