// Package callerauth signs and verifies the runtime's internal callers: the
// processes that call a Restate handler through the ingress (design: R3 Task
// 16b). The private network is not a security boundary, so a handler that
// changes approval state (RunSignals/Transition) accepts a call only when it
// carries a short-lived Ed25519 JWS from a caller listed for that handler.
//
// Every caller role has its own key, separate from every other purpose: the
// tool-token key (toolauth) signs tokens that apps receive and is never used
// here. The roles are fixed: apigw (the gateway process), runtime-internal
// (the runtime's own goroutines) and bridge (the sandbox results bridge).
//
// The token travels in the X-Internal-Caller header. Its typ is internal-caller+jwt,
// distinct from every app-facing typ, and its claims are iss (the caller),
// aud ("Service/Handler"), key (the Restate object or workflow key the call
// targets; empty for an unkeyed service, or the target object a gate service
// forwards to), bh (base64url SHA-256 of the raw request body), iat, exp (at
// most 60 s after iat) and jti (128 random bits).
//
// Invariant: no function here logs or returns a token, a key or a claim value
// in an error. A refusal is one Outcome from a closed set; the handler answers
// every refusal with the same opaque terminal error.
package callerauth

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
)

const (
	// Header is the request header carrying the caller token. The task
	// brief named it X-Kin-Caller and the typ kin-caller+jwt; the runtime's
	// no-app-name rule (conformance TestNoKinNamesInRuntime) forbids an app
	// name in a runtime string, so both use the neutral "internal" instead.
	Header = "X-Internal-Caller"
	// Typ is the JOSE typ of a caller token. No app-facing token uses it.
	Typ = "internal-caller+jwt"
	// MaxLifetime bounds exp - iat.
	MaxLifetime = 60 * time.Second
	// MaxFutureIAT is how far iat may be ahead of the verifier's clock.
	MaxFutureIAT = 60 * time.Second
	// ReplayTTL is how long a seen jti is remembered: longer than any token
	// can be accepted (its lifetime plus the clock skew), with a margin.
	ReplayTTL = MaxLifetime + MaxFutureIAT + time.Minute
	// MaxTokenBytes bounds a header value before it is parsed.
	MaxTokenBytes = 4096
)

// Role is one caller identity. The set is closed: a registry naming any other
// caller does not load.
type Role string

// The caller roles.
const (
	// RoleAPIGW is held by the gateway process only.
	RoleAPIGW Role = "apigw"
	// RoleRuntimeInternal is held by the runtime process for its own
	// goroutines (hold sweeper, capability-expiry watcher, in-flight stopper,
	// abandon sweep).
	RoleRuntimeInternal Role = "runtime-internal"
	// RoleBridge is held by cmd/bridge, which delivers sandbox results
	// through SandboxGate/DeliverResult (R3 Task 16c).
	RoleBridge Role = "bridge"
)

// Roles returns every caller role.
func Roles() []Role { return []Role{RoleAPIGW, RoleRuntimeInternal, RoleBridge} }

// Valid reports whether r is one of the defined roles.
func (r Role) Valid() bool {
	for _, known := range Roles() {
		if r == known {
			return true
		}
	}
	return false
}

// Outcome is the closed result of one verification. It is the metric label of
// agentruntime.callerauth.verify; it never reaches the caller.
type Outcome string

// The verification outcomes.
const (
	OutcomeOK        Outcome = "ok"
	OutcomeMissing   Outcome = "missing"
	OutcomeInvalid   Outcome = "invalid"
	OutcomeExpired   Outcome = "expired"
	OutcomeReplay    Outcome = "replay"
	OutcomeForbidden Outcome = "forbidden"
)

// Outcomes returns every outcome, for the metric's closed label set.
func Outcomes() []Outcome {
	return []Outcome{OutcomeOK, OutcomeMissing, OutcomeInvalid, OutcomeExpired, OutcomeReplay, OutcomeForbidden}
}

// MaxKeysPerCaller is how many public keys one caller may have at a time: the
// current one and, during a rotation, the next or previous one.
const MaxKeysPerCaller = 2

// kidPattern bounds a key id: it is configuration, but it is also read from
// an untrusted header before the lookup.
var kidPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// audPattern is "Service/Handler".
var audPattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,63}/[A-Za-z][A-Za-z0-9_]{0,63}$`)

// jtiPattern is 128 bits of base64url without padding.
var jtiPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)

// Audience returns the aud of a call to service's handler.
func Audience(service, handler string) string { return service + "/" + handler }

// ValidAudience reports whether aud is a "Service/Handler" name.
func ValidAudience(aud string) bool { return audPattern.MatchString(aud) }

// BodyHash returns the bh claim of a request body.
func BodyHash(body []byte) string {
	sum := sha256.Sum256(body)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// claims is the token's payload.
type claims struct {
	Iss string `json:"iss"`
	Aud string `json:"aud"`
	Key string `json:"key"`
	BH  string `json:"bh"`
	Iat int64  `json:"iat"`
	Exp int64  `json:"exp"`
	JTI string `json:"jti"`
}

// Signer signs caller tokens for one role with one key.
type Signer struct {
	caller   Role
	kid      string
	key      ed25519.PrivateKey
	lifetime time.Duration
	now      func() time.Time
}

// NewSigner returns a signer for caller with key published under kid.
func NewSigner(caller Role, kid string, key ed25519.PrivateKey) (*Signer, error) {
	if !caller.Valid() {
		return nil, errors.New("callerauth: unknown caller role")
	}
	if !kidPattern.MatchString(kid) {
		return nil, errors.New("callerauth: key id is invalid")
	}
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("callerauth: key is not an Ed25519 private key")
	}
	return &Signer{caller: caller, kid: kid, key: append(ed25519.PrivateKey(nil), key...), lifetime: MaxLifetime, now: time.Now}, nil
}

// Caller is the role this signer signs as.
func (s *Signer) Caller() Role { return s.caller }

// KeyID is the kid this signer's tokens carry.
func (s *Signer) KeyID() string { return s.kid }

// PublicKey is the public half of the signing key, for a registry entry.
func (s *Signer) PublicKey() ed25519.PublicKey {
	pub, _ := s.key.Public().(ed25519.PublicKey)
	return pub
}

// Sign returns the header value for one call to aud ("Service/Handler") on
// key (the Restate object or workflow key; empty for an unkeyed service) with
// this raw request body.
func (s *Signer) Sign(aud, key string, body []byte) (string, error) {
	if s == nil {
		return "", errors.New("callerauth: no signer")
	}
	return s.signAt(s.now(), s.lifetime, aud, key, body, "")
}

// SignAt is Sign with an explicit clock: iat is now and exp is now + 60 s.
// Operators use Sign; SignAt exists so tests can make expired and future
// tokens with a real key.
func (s *Signer) SignAt(now time.Time, aud, key string, body []byte) (string, error) {
	if s == nil {
		return "", errors.New("callerauth: no signer")
	}
	return s.signAt(now, s.lifetime, aud, key, body, "")
}

// signAt signs with an explicit clock, lifetime and (for tests) jti.
func (s *Signer) signAt(now time.Time, lifetime time.Duration, aud, key string, body []byte, jti string) (string, error) {
	if !ValidAudience(aud) {
		return "", errors.New("callerauth: audience is not Service/Handler")
	}
	if jti == "" {
		var b [16]byte
		if _, err := rand.Read(b[:]); err != nil {
			return "", fmt.Errorf("callerauth: jti: %w", err)
		}
		jti = base64.RawURLEncoding.EncodeToString(b[:])
	}
	payload, err := json.Marshal(claims{
		Iss: string(s.caller),
		Aud: aud,
		Key: key,
		BH:  BodyHash(body),
		Iat: now.Unix(),
		Exp: now.Add(lifetime).Unix(),
		JTI: jti,
	})
	if err != nil {
		return "", fmt.Errorf("callerauth: encode claims: %w", err)
	}
	opts := (&jose.SignerOptions{}).WithType(jose.ContentType(Typ)).WithHeader(jose.HeaderKey("kid"), s.kid)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: s.key}, opts)
	if err != nil {
		return "", fmt.Errorf("callerauth: signer: %w", err)
	}
	signed, err := signer.Sign(payload)
	if err != nil {
		return "", fmt.Errorf("callerauth: sign: %w", err)
	}
	out, err := signed.CompactSerialize()
	if err != nil {
		return "", fmt.Errorf("callerauth: serialize: %w", err)
	}
	return out, nil
}

// Checked is what a token that passed every stateless check says about its
// caller. JTI is checked against the replay store separately.
type Checked struct {
	Caller Role
	Aud    string
	JTI    string
	Exp    time.Time
}

// Check runs every stateless check on token for a call to aud on key with
// body: the typ, the algorithm, the kid (which must belong to iss), the
// signature, aud, key, the body hash, the lifetime, expiry and a future iat,
// and whether iss is listed for aud. It does not consult the replay store.
func (r *Registry) Check(token, aud, key string, body []byte, now time.Time) (Checked, Outcome) {
	if token == "" {
		return Checked{}, OutcomeMissing
	}
	if r == nil || len(token) > MaxTokenBytes || !ValidAudience(aud) {
		return Checked{}, OutcomeInvalid
	}
	signed, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{jose.EdDSA})
	if err != nil || len(signed.Signatures) != 1 {
		return Checked{}, OutcomeInvalid
	}
	header := signed.Signatures[0].Protected
	if header.Algorithm != string(jose.EdDSA) {
		return Checked{}, OutcomeInvalid
	}
	typ, _ := header.ExtraHeaders[jose.HeaderType].(string)
	if typ != Typ {
		return Checked{}, OutcomeInvalid
	}
	if !kidPattern.MatchString(header.KeyID) {
		return Checked{}, OutcomeInvalid
	}
	// The issuer is read before the signature is checked only to choose the
	// key set; nothing else in the payload is trusted until it verifies.
	var unverified claims
	if err := json.Unmarshal(signed.UnsafePayloadWithoutVerification(), &unverified); err != nil {
		return Checked{}, OutcomeInvalid
	}
	caller := Role(unverified.Iss)
	entry, ok := r.callers[caller]
	if !ok {
		return Checked{}, OutcomeInvalid
	}
	pub, ok := entry.keys[header.KeyID]
	if !ok {
		// An unknown kid, or one that belongs to another caller.
		return Checked{}, OutcomeInvalid
	}
	payload, err := signed.Verify(pub)
	if err != nil {
		return Checked{}, OutcomeInvalid
	}
	var c claims
	dec := json.NewDecoder(strings.NewReader(string(payload)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return Checked{}, OutcomeInvalid
	}
	if Role(c.Iss) != caller || c.Aud != aud || c.Key != key || !jtiPattern.MatchString(c.JTI) {
		return Checked{}, OutcomeInvalid
	}
	if c.BH != BodyHash(body) {
		return Checked{}, OutcomeInvalid
	}
	if c.Iat <= 0 || c.Exp <= c.Iat || c.Exp-c.Iat > int64(MaxLifetime/time.Second) {
		return Checked{}, OutcomeInvalid
	}
	if c.Iat > now.Add(MaxFutureIAT).Unix() {
		return Checked{}, OutcomeExpired
	}
	if now.Unix() >= c.Exp {
		return Checked{}, OutcomeExpired
	}
	if !entry.allow[aud] {
		return Checked{}, OutcomeForbidden
	}
	return Checked{Caller: caller, Aud: aud, JTI: c.JTI, Exp: time.Unix(c.Exp, 0)}, OutcomeOK
}
