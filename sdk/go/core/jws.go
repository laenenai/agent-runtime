package core

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"regexp"
	"strings"
	"time"
)

// contractIDRE is the shape of every opaque id a signed object carries.
var contractIDRE = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

// The typ values of the signed objects (contract §2.3, §2.5, §2.7, §12f).
const (
	TypThreadSettings = "app-thread-settings+jwt"
	TypMessage        = "app-message+jwt"
	TypApproval       = "app-approval+jwt"
	TypControl        = "app-control+jwt"
	TypWatch          = "app-watch+jwt"
	TypCall           = "runtime-call+jwt"
	TypJobCall        = "runtime-job-call+jwt"
	TypConnectCall    = "runtime-connect-call+jwt"
	TypSyncCall       = "runtime-sync-call+jwt"
	TypToolCall       = "runtime-tool+jwt"
	TypToolList       = "runtime-tool-list+jwt"
)

// Contract bounds for signed objects (contract §2.1, §2.2, §2.3, §2.5, §2.7).
const (
	Leeway             = 60 * time.Second
	MaxMessageLifetime = 900 * time.Second
	MaxCallLifetime    = 60 * time.Second
	MaxWatchLifetime   = 60 * time.Second
	MaxCommandLifetime = 300 * time.Second
	MaxTokenBytes      = 2048
	MaxSettingsBytes   = 8192
)

// ErrVerify is wrapped by every verification refusal. The error names the
// failed rule (typ, aud, exp, ...) and never a claim value, token, key or URL.
var ErrVerify = errors.New("core: verification refused")

// ErrSign is wrapped by every signing refusal. It never carries the key or a
// claim value.
var ErrSign = errors.New("core: signing refused")

// JWK is one JSON Web Key as published in a JWKS. Only the fields core needs
// to verify ES256 and EdDSA signatures are interpreted.
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	Kid string `json:"kid"`
	Alg string `json:"alg,omitempty"`
	Use string `json:"use,omitempty"`
	X   string `json:"x"`
	Y   string `json:"y,omitempty"`
}

// JWKSet is a JSON Web Key Set as fetched from a deployment's pinned JWKS URL.
type JWKSet struct {
	Keys []JWK `json:"keys"`
}

// Signer holds one ES256 app signing key and its key id. The private key is
// unexported and every rendering prints only the key id.
type Signer struct {
	key *ecdsa.PrivateKey
	kid string
}

// NewSigner returns a signer for key under kid. The key must be a P-256 key.
func NewSigner(key *ecdsa.PrivateKey, kid string) (*Signer, error) {
	if key == nil || key.Curve == nil || key.Curve.Params().BitSize != elliptic.P256().Params().BitSize {
		return nil, fmt.Errorf("core: ES256 key: %w", ErrSign)
	}
	if !contractIDRE.MatchString(kid) {
		return nil, fmt.Errorf("core: kid: %w", ErrSign)
	}
	return &Signer{key: key, kid: kid}, nil
}

// KeyID returns the signer's key id. It is not secret.
func (s *Signer) KeyID() string {
	if s == nil {
		return ""
	}
	return s.kid
}

// PublicKey returns a copy of the signer's public key.
func (s *Signer) PublicKey() *ecdsa.PublicKey {
	if s == nil || s.key == nil {
		return nil
	}
	return &ecdsa.PublicKey{
		Curve: s.key.Curve,
		X:     new(big.Int).Set(s.key.X),
		Y:     new(big.Int).Set(s.key.Y),
	}
}

// JWK returns the signer's public key as a JWK.
func (s *Signer) JWK() JWK {
	if s == nil || s.key == nil {
		return JWK{}
	}
	x := make([]byte, 32)
	y := make([]byte, 32)
	s.key.X.FillBytes(x)
	s.key.Y.FillBytes(y)
	return JWK{
		Kty: "EC",
		Crv: "P-256",
		Kid: s.kid,
		Alg: "ES256",
		Use: "sig",
		X:   base64.RawURLEncoding.EncodeToString(x),
		Y:   base64.RawURLEncoding.EncodeToString(y),
	}
}

// JWKS returns a key set publishing the signer's public key.
func (s *Signer) JWKS() JWKSet {
	if s == nil || s.key == nil {
		return JWKSet{}
	}
	return JWKSet{Keys: []JWK{s.JWK()}}
}

// String prints only the key id.
func (s *Signer) String() string {
	if s == nil {
		return "core.Signer(nil)"
	}
	return "core.Signer(kid=" + s.kid + ")"
}

// GoString prints only the key id.
func (s *Signer) GoString() string { return s.String() }

// Format prints only the key id for every fmt verb, so no verb can reflect the
// private key.
func (s *Signer) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, s.String())
}

// MarshalJSON renders the signer safely for json.Marshal.
func (s *Signer) MarshalJSON() ([]byte, error) {
	return json.Marshal(s.String())
}

// LogValue renders the signer safely for both slog handlers.
func (s *Signer) LogValue() slog.Value {
	return slog.StringValue(s.String())
}

// Sign signs claims as a compact JWS with alg ES256 and the given typ. It
// refuses an empty typ, a payload that is not a JSON object, nbf on the two
// command types (contract §9, §10), and an encoded object over its size limit.
func (s *Signer) Sign(typ string, claims any) (string, error) {
	if s == nil || s.key == nil {
		return "", fmt.Errorf("core: signing key: %w", ErrSign)
	}
	if typ == "" {
		return "", fmt.Errorf("core: typ: %w", ErrSign)
	}
	payload, err := json.Marshal(claims)
	if err != nil || len(payload) == 0 || payload[0] != '{' {
		return "", fmt.Errorf("core: claims: %w", ErrSign)
	}
	if typ == TypApproval || typ == TypControl {
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(payload, &obj); err != nil {
			return "", fmt.Errorf("core: claims: %w", ErrSign)
		}
		if _, ok := obj["nbf"]; ok {
			return "", fmt.Errorf("core: nbf: %w", ErrSign)
		}
	}

	headerJSON, err := json.Marshal(struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
		Kid string `json:"kid"`
	}{Alg: "ES256", Typ: typ, Kid: s.kid})
	if err != nil {
		return "", fmt.Errorf("core: header: %w", ErrSign)
	}
	input := base64.RawURLEncoding.EncodeToString(headerJSON) + "." +
		base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(input))
	r, ss, err := ecdsa.Sign(rand.Reader, s.key, digest[:])
	if err != nil {
		return "", fmt.Errorf("core: sign: %w", ErrSign)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	ss.FillBytes(sig[32:])
	raw := input + "." + base64.RawURLEncoding.EncodeToString(sig)

	limit := MaxTokenBytes
	if typ == TypThreadSettings {
		limit = MaxSettingsBytes
	}
	if len(raw) > limit {
		if typ == TypThreadSettings {
			return "", fmt.Errorf("core: settings exceeds 8 KiB: %w", ErrSign)
		}
		return "", fmt.Errorf("core: token exceeds 2 KiB: %w", ErrSign)
	}
	return raw, nil
}

func verifyErr(rule string) error {
	return fmt.Errorf("core: %s: %w", rule, ErrVerify)
}

// verifyCompact checks the compact JWS framing, the protected header rules and
// the signature against keys, and returns the raw payload. It is the shared
// verifier for ES256 app objects and EdDSA runtime tokens.
func verifyCompact(raw string, keys JWKSet, wantAlg, wantTyp string, limit int) ([]byte, error) {
	if len(raw) > limit {
		return nil, verifyErr("size")
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" {
		return nil, verifyErr("compact")
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, verifyErr("header")
	}
	payloadJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, verifyErr("claims")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, verifyErr("signature")
	}
	if !validJSON(headerJSON) || !validJSON(payloadJSON) {
		return nil, verifyErr("claims")
	}
	if !payloadMembersAllowed(payloadJSON, wantTyp) {
		return nil, verifyErr("claims")
	}

	var hdr map[string]json.RawMessage
	if err := json.Unmarshal(headerJSON, &hdr); err != nil || hdr == nil {
		return nil, verifyErr("header")
	}
	for name := range hdr {
		switch name {
		case "alg", "kid", "typ", "jku", "x5u", "x5c", "jwk":
			// jku, x5u, x5c and jwk are ignored (RFC 8725 §3.1).
		case "crit":
			return nil, verifyErr("crit")
		default:
			return nil, verifyErr("header")
		}
	}
	alg, ok := stringMember(hdr, "alg")
	if !ok || alg != wantAlg {
		return nil, verifyErr("alg")
	}
	typ, ok := stringMember(hdr, "typ")
	if !ok || typ != wantTyp {
		return nil, verifyErr("typ")
	}
	kid, ok := stringMember(hdr, "kid")
	if !ok || kid == "" {
		return nil, verifyErr("header")
	}

	signingInput := parts[0] + "." + parts[1]
	if !verifySignature(alg, []byte(signingInput), sig, keys, kid) {
		return nil, verifyErr("signature")
	}
	return payloadJSON, nil
}

// allowedPayloadMembers lists, per typ, the claim members the contract defines.
// Any other member at the top level is refused.
func allowedPayloadMembers(typ string) map[string]bool {
	set := func(names ...string) map[string]bool {
		m := make(map[string]bool, len(names))
		for _, name := range names {
			m[name] = true
		}
		return m
	}
	switch typ {
	case TypThreadSettings:
		return set("iss", "aud", "iat", "thread", "tenant", "space", "owner",
			"settings_version", "ceiling", "limits", "approval_wait_seconds",
			"approval_hold_seconds", "ctx", "model_policy")
	case TypMessage:
		return set("iss", "aud", "sub", "tenant", "thread", "settings_version",
			"inputs", "messages", "outputs", "jti", "iat", "exp", "agent", "grant", "ctx")
	case TypApproval:
		return set("iss", "aud", "tenant", "thread", "mjti", "run", "approval",
			"action_hash", "approver", "decision", "confirmation", "jti", "iat", "exp")
	case TypControl:
		return set("iss", "aud", "tenant", "action", "target", "reason", "seq",
			"decided", "duration_seconds", "jti", "iat", "exp")
	case TypWatch:
		return set("iss", "aud", "tenant", "run", "jti", "iat", "exp")
	case TypCall:
		return set("iss", "aud", "app", "sub", "tenant", "space", "thread", "mjti",
			"act", "scope", "jti", "iat", "exp", "agent", "grant", "sig", "sseq")
	case TypJobCall:
		return set("iss", "aud", "app", "tenant", "job", "act", "scope", "jti", "iat", "exp")
	case TypConnectCall:
		return set("iss", "aud", "app", "tenant", "intent", "act", "scope", "jti", "iat", "exp")
	case TypSyncCall:
		return set("iss", "aud", "app", "act", "scope", "jti", "iat", "exp")
	case TypToolCall:
		return set("iss", "aud", "app", "sub", "tenant", "space", "thread", "mjti",
			"agent", "grant", "act", "scope", "args", "approval", "label", "jti", "iat", "exp")
	case TypToolList:
		return set("iss", "aud", "app", "tenant", "act", "scope", "jti", "iat", "exp")
	default:
		return nil
	}
}

func payloadMembersAllowed(payload []byte, typ string) bool {
	allowed := allowedPayloadMembers(typ)
	if allowed == nil {
		return true
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(payload, &obj); err != nil || obj == nil {
		return false
	}
	for name := range obj {
		if !allowed[name] {
			return false
		}
	}
	return true
}

func stringMember(m map[string]json.RawMessage, name string) (string, bool) {
	raw, ok := m[name]
	if !ok {
		return "", false
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", false
	}
	return s, true
}

// validJSON reports whether data is one JSON value with no duplicate object
// members at any depth and no trailing data.
func validJSON(data []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := scanJSONValue(dec); err != nil {
		return false
	}
	_, err := dec.Token()
	return errors.Is(err, io.EOF)
}

func scanJSONValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := keyTok.(string)
			if !ok {
				return errors.New("core: object key")
			}
			if _, dup := seen[key]; dup {
				return errors.New("core: duplicate member")
			}
			seen[key] = struct{}{}
			if err := scanJSONValue(dec); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	case '[':
		for dec.More() {
			if err := scanJSONValue(dec); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	default:
		return errors.New("core: unexpected delimiter")
	}
}

// verifySignature tries every key in keys with the token's kid. More than one
// key may share a kid during rotation; the first signature that verifies wins.
func verifySignature(alg string, input, sig []byte, keys JWKSet, kid string) bool {
	for _, key := range keys.Keys {
		if key.Kid != kid {
			continue
		}
		switch alg {
		case "ES256":
			if len(sig) != 64 {
				continue
			}
			pub, ok := es256PublicKey(key)
			if !ok {
				continue
			}
			r := new(big.Int).SetBytes(sig[:32])
			s := new(big.Int).SetBytes(sig[32:])
			digest := sha256.Sum256(input)
			if ecdsa.Verify(pub, digest[:], r, s) {
				return true
			}
		case "EdDSA":
			if len(sig) != ed25519.SignatureSize {
				continue
			}
			pub, ok := ed25519PublicKey(key)
			if !ok {
				continue
			}
			if ed25519.Verify(pub, input, sig) {
				return true
			}
		}
	}
	return false
}

func es256PublicKey(jwk JWK) (*ecdsa.PublicKey, bool) {
	if jwk.Kty != "EC" || jwk.Crv != "P-256" {
		return nil, false
	}
	if jwk.Alg != "" && jwk.Alg != "ES256" {
		return nil, false
	}
	if jwk.Use != "" && jwk.Use != "sig" {
		return nil, false
	}
	x, err := base64.RawURLEncoding.DecodeString(jwk.X)
	if err != nil || len(x) != 32 {
		return nil, false
	}
	y, err := base64.RawURLEncoding.DecodeString(jwk.Y)
	if err != nil || len(y) != 32 {
		return nil, false
	}
	uncompressed := make([]byte, 1+32+32)
	uncompressed[0] = 4
	copy(uncompressed[1:33], x)
	copy(uncompressed[33:], y)
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), uncompressed)
	if err != nil {
		return nil, false
	}
	return pub, true
}

func ed25519PublicKey(jwk JWK) (ed25519.PublicKey, bool) {
	if jwk.Kty != "OKP" || jwk.Crv != "Ed25519" {
		return nil, false
	}
	if jwk.Alg != "" && jwk.Alg != "EdDSA" {
		return nil, false
	}
	if jwk.Use != "" && jwk.Use != "sig" {
		return nil, false
	}
	x, err := base64.RawURLEncoding.DecodeString(jwk.X)
	if err != nil || len(x) != ed25519.PublicKeySize {
		return nil, false
	}
	return ed25519.PublicKey(x), true
}
