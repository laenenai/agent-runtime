// Package authtest mints run tokens in the legacy shape cmd/devissuer's
// removed POST /token used to produce: EdDSA over the run claims, a short
// lifetime and a fresh jti per token. E-6 removed every verifier that accepted
// them, so these tokens exist for tests that prove the refusal — and for the
// runtime's internal tool tokens, which embed the same claims shape.
//
// It is a sibling package rather than a _test.go file so the authn, apigw and
// agent tests can share it; nothing in the production code imports it.
package authtest

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/laenenai/agent-runtime/internal/authn"
)

// DefaultIssuer is the iss a test that does not name one gets.
const DefaultIssuer = "https://app.example"

// runTokenAudience is the aud the legacy run token carried. It stays the shape's
// default so a minted token is exactly what the removed path used to accept.
const runTokenAudience = "agent-runtime"

// Issuer holds one Ed25519 key pair and the kid its JWKS publishes.
type Issuer struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
	kid  string
}

// New returns an issuer with a fresh key.
func New() (*Issuer, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("authtest: generate key: %w", err)
	}
	kid, err := thumbprint(pub)
	if err != nil {
		return nil, err
	}
	return &Issuer{pub: pub, priv: priv, kid: kid}, nil
}

// KeyID is the kid the JWKS publishes and Mint puts in a token's header.
func (i *Issuer) KeyID() string { return i.kid }

// PrivateKey is the signing key, for a test that mints with a different kid.
func (i *Issuer) PrivateKey() ed25519.PrivateKey { return i.priv }

// PublicKey is the verification key.
func (i *Issuer) PublicKey() ed25519.PublicKey { return i.pub }

// JWKS is the JSON key set an app publishes at APP_JWKS_URL.
func (i *Issuer) JWKS() ([]byte, error) {
	set := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
		Key:       i.pub,
		KeyID:     i.kid,
		Algorithm: string(jose.EdDSA),
		Use:       "sig",
	}}}
	data, err := json.Marshal(set)
	if err != nil {
		return nil, fmt.Errorf("authtest: marshal jwks: %w", err)
	}
	return data, nil
}

// Options overrides what Mint would otherwise take from the issuer or the
// claims. The zero value is a token in the legacy run-token shape.
type Options struct {
	// Audience defaults to the legacy run token's. A tool token or another
	// service's token is minted by naming its audience here.
	Audience string
	// KeyID and Key default to the issuer's. Another kid or key mints a token
	// whose signature cannot be checked against this issuer's JWKS.
	KeyID string
	Key   ed25519.PrivateKey
	// NotBefore defaults to the claims' IssuedAt.
	NotBefore time.Time
	// OmitJTI mints a token without a jti, which no verifier may accept: such a
	// token cannot be protected from replay.
	OmitJTI bool
}

// Mint returns a compact JWS carrying claims. Empty Issuer, IssuedAt, ExpiresAt
// and JTI are filled in: DefaultIssuer, now, now+10m and a random identifier.
func (i *Issuer) Mint(c authn.RunClaims, o Options) (string, error) {
	if i == nil {
		return "", errors.New("authtest: nil issuer")
	}
	now := time.Now()
	if c.Issuer == "" {
		c.Issuer = DefaultIssuer
	}
	if c.IssuedAt.IsZero() {
		c.IssuedAt = now
	}
	if c.ExpiresAt.IsZero() {
		c.ExpiresAt = c.IssuedAt.Add(10 * time.Minute)
	}
	if c.JTI == "" && !o.OmitJTI {
		jti, err := newJTI()
		if err != nil {
			return "", err
		}
		c.JTI = jti
	}
	if o.Audience == "" {
		o.Audience = runTokenAudience
	}
	if o.KeyID == "" {
		o.KeyID = i.kid
	}
	if o.Key == nil {
		o.Key = i.priv
	}
	if o.NotBefore.IsZero() {
		o.NotBefore = c.IssuedAt
	}

	payload, err := json.Marshal(tokenClaims{
		Iss:    c.Issuer,
		Sub:    c.Subject,
		Aud:    o.Audience,
		Exp:    c.ExpiresAt.Unix(),
		Nbf:    o.NotBefore.Unix(),
		Iat:    c.IssuedAt.Unix(),
		JTI:    c.JTI,
		Tenant: c.Tenant,
		Space:  c.Space,
		Thread: c.Thread,
		Label:  c.Label,
		Roles:  c.Roles,
		Skills: c.Skills,
	})
	if err != nil {
		return "", fmt.Errorf("authtest: marshal claims: %w", err)
	}

	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.EdDSA, Key: o.Key},
		(&jose.SignerOptions{}).WithHeader("kid", o.KeyID),
	)
	if err != nil {
		return "", fmt.Errorf("authtest: signer: %w", err)
	}
	signed, err := signer.Sign(payload)
	if err != nil {
		return "", fmt.Errorf("authtest: sign: %w", err)
	}
	raw, err := signed.CompactSerialize()
	if err != nil {
		return "", fmt.Errorf("authtest: serialize: %w", err)
	}
	return raw, nil
}

// tokenClaims is the wire form of a run token.
type tokenClaims struct {
	Iss    string           `json:"iss"`
	Sub    string           `json:"sub"`
	Aud    string           `json:"aud"`
	Exp    int64            `json:"exp"`
	Nbf    int64            `json:"nbf,omitempty"`
	Iat    int64            `json:"iat"`
	JTI    string           `json:"jti"`
	Tenant string           `json:"tenant"`
	Space  string           `json:"space"`
	Thread string           `json:"thread"`
	Label  string           `json:"label,omitempty"`
	Roles  []string         `json:"roles,omitempty"`
	Skills []authn.SkillRef `json:"skills,omitempty"`
}

func newJTI() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("authtest: jti: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

func thumbprint(pub ed25519.PublicKey) (string, error) {
	sum, err := (&jose.JSONWebKey{Key: pub}).Thumbprint(crypto.SHA256)
	if err != nil {
		return "", fmt.Errorf("authtest: thumbprint: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(sum), nil
}
