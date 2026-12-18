// Package toolauth issues and verifies the runtime's per-tool tokens (design
// §17a).
//
// The runtime never forwards a run token to a tool. For every MCP call it mints
// a new, narrower token: the same identity (subject, tenant, space, roles,
// label, thread) with aud set to the gateway target, scope set to exactly one
// server-side tool name, a sixty-second lifetime, and an RFC 8693 actor claim
// naming the runtime and the run. A token that is captured is therefore useful
// for one tool for a minute, not for every tool the run may use.
//
// Invariant: no method here logs a token or a private key, and no verification
// error includes one. The verifier returns one opaque sentinel for every
// refusal so a caller cannot learn which check failed.
package toolauth

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/natsx"
)

const (
	// Issuer is the iss every tool token carries. agentgateway is configured
	// with the same value, and a run token (whose iss is the user's app) or any
	// other service's token is refused.
	Issuer = "agent-runtime"
	// ToolLifetime is how long a tool token lives. It is deliberately short:
	// the token is minted per call, not per run.
	ToolLifetime = 60 * time.Second
	// ClockSkew is how far exp, nbf and iat may disagree with this machine's
	// clock.
	ClockSkew = 30 * time.Second

	jwksRefreshMin = time.Minute
	jwksMaxBytes   = 1 << 20
	jwksTimeout    = 10 * time.Second
)

// ErrInvalidToolToken is returned for every token this package refuses: a bad
// algorithm, a bad signature, the wrong issuer or audience, a time outside the
// window, an over-long lifetime, an unknown kid or a malformed claim. It never
// names which check failed.
var ErrInvalidToolToken = errors.New("toolauth: invalid tool token")

// allowedAlgorithms is the tool token's signature allowlist. The runtime signs
// with EdDSA; no other algorithm is accepted, so an app key or a symmetric key
// cannot be used to mint a token that looks like one of ours.
var allowedAlgorithms = []jose.SignatureAlgorithm{jose.EdDSA}

// Act is the actor claim's caller-controlled part. The runtime is always the
// actor (the sub claim is fixed), and a user call names the run and thread it
// was derived from.
type Act struct {
	Run    string `json:"run,omitempty"`
	Thread string `json:"thread,omitempty"`
}

// ToolClaims is the verified identity one tool token carries. It is deliberately
// narrower than the run token: no skill URLs, no hashes, no run-token jti.
type ToolClaims struct {
	Issuer  string
	Subject string
	Tenant  string
	Space   string
	Thread  string
	Label   string
	Roles   []string
	// Run and ActSubject come from the act claim. ActSubject is always
	// "agent-runtime" for a token this package accepts.
	Run        string
	ActSubject string
	// Target is the aud the token was minted for (a gateway target name).
	Target string
	// Scope is the one server-side tool name the token may call.
	Scope     string
	ExpiresAt time.Time
	IssuedAt  time.Time
}

// String implements fmt.Stringer without rendering the token. ToolClaims holds
// no token bytes, but keeping the type quiet keeps a future field from being
// printed by a debug line.
func (c ToolClaims) String() string {
	return fmt.Sprintf("toolauth.ToolClaims{subject:%q tenant:%q target:%q scope:%q}",
		c.Subject, c.Tenant, c.Target, c.Scope)
}

// LogValue implements slog.LogValuer, so a structured log line names the
// identity and scope rather than reflecting the whole value.
func (c ToolClaims) LogValue() slog.Value { return slog.StringValue(c.String()) }

// signingKey is one key and the kid its tokens and JWKS carry.
type signingKey struct {
	key ed25519.PrivateKey
	kid string
}

// Signer mints tool tokens with one current key and, during a rotation, one
// previous key whose public half is still published. It is immutable after
// construction and safe for concurrent use.
type Signer struct {
	current  signingKey
	previous *signingKey
}

// NewSigner returns a signer for key. When kid is empty, the key's RFC 7638
// thumbprint is used, so a caller that has only a key file still publishes a
// stable identifier.
func NewSigner(key ed25519.PrivateKey, kid string) *Signer {
	s := &Signer{}
	if len(key) == ed25519.PrivateKeySize {
		if kid == "" {
			kid, _ = KeyID(key.Public().(ed25519.PublicKey))
		}
		s.current = signingKey{key: append(ed25519.PrivateKey(nil), key...), kid: kid}
	}
	return s
}

// WithPrevious returns a signer that keeps current as the signing key but also
// publishes previousKey under previousKID. A token signed with the previous key
// before a rotation therefore still verifies, while every new token uses the
// current key. It returns s unchanged when previousKey is not a usable key.
func (s *Signer) WithPrevious(previousKey ed25519.PrivateKey, previousKID string) *Signer {
	if s == nil || len(previousKey) != ed25519.PrivateKeySize {
		return s
	}
	if previousKID == "" {
		previousKID, _ = KeyID(previousKey.Public().(ed25519.PublicKey))
	}
	out := &Signer{current: s.current, previous: &signingKey{
		key: append(ed25519.PrivateKey(nil), previousKey...),
		kid: previousKID,
	}}
	return out
}

// KeyID returns the RFC 7638 thumbprint of an Ed25519 public key, base64url
// encoded without padding. It is the kid this package publishes by default.
func KeyID(pub ed25519.PublicKey) (string, error) {
	if len(pub) != ed25519.PublicKeySize {
		return "", errors.New("toolauth: invalid Ed25519 public key")
	}
	sum, err := (&jose.JSONWebKey{Key: pub}).Thumbprint(crypto.SHA256)
	if err != nil {
		return "", fmt.Errorf("toolauth: key thumbprint: %w", err)
	}
	return base64RawURL(sum), nil
}

// base64RawURL encodes b as unpadded base64url, the form JOSE uses.
func base64RawURL(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// JWKS returns the public key set agentgateway and toolsd verify against: the
// current key and, while a rotation is in progress, the previous one.
func (s *Signer) JWKS() []byte {
	if s == nil || len(s.current.key) != ed25519.PrivateKeySize {
		return nil
	}
	keys := []jose.JSONWebKey{publicJWK(s.current.key, s.current.kid)}
	if s.previous != nil {
		keys = append(keys, publicJWK(s.previous.key, s.previous.kid))
	}
	data, err := json.Marshal(jose.JSONWebKeySet{Keys: keys})
	if err != nil {
		// Marshalling a public key cannot fail for a value this package built.
		return nil
	}
	return data
}

// publicJWK renders the verification half of one signing key.
func publicJWK(key ed25519.PrivateKey, kid string) jose.JSONWebKey {
	return jose.JSONWebKey{
		Key:       key.Public().(ed25519.PublicKey),
		KeyID:     kid,
		Algorithm: string(jose.EdDSA),
		Use:       "sig",
	}
}

// Mint issues the tool token for one MCP call. run is the verified identity the
// runtime derived from the run token; act names the run and thread the call
// belongs to; target is the gateway target (the token's aud); tool is the
// server-side tool name (the token's scope).
//
// Mint only narrows a valid run identity. It refuses an incomplete or malformed
// identity, a different thread than the run's, and an empty or unsafe target or
// tool, so a caller cannot use it to widen a token's reach.
func (s *Signer) Mint(run authn.RunClaims, act Act, target, tool string) (string, error) {
	if err := s.check(); err != nil {
		return "", err
	}
	if err := validRunClaims(run); err != nil {
		return "", err
	}
	if act.Run == "" || !natsx.ValidID(act.Run) {
		return "", errors.New("toolauth: act run: " + natsx.ErrInvalidID.Error())
	}
	if act.Thread == "" {
		act.Thread = run.Thread
	}
	if act.Thread != run.Thread {
		return "", errors.New("toolauth: act thread does not match the run token")
	}
	if !validClaim(target) || !validClaim(tool) {
		return "", errors.New("toolauth: target and scope must be non-empty token-safe names")
	}
	return s.mintAt(time.Now(), run, act, target, tool)
}

// MintService issues the runtime's own discovery token. It carries no user
// identity: agentgateway accepts it only for the tools/list scope, so discovery
// still works without a run while a tool call cannot use it.
func (s *Signer) MintService(aud, scope string) (string, error) {
	if err := s.check(); err != nil {
		return "", err
	}
	if !validClaim(aud) || !validClaim(scope) {
		return "", errors.New("toolauth: service audience and scope must be non-empty token-safe names")
	}
	now := time.Now().UTC()
	claims := tokenClaims{
		Iss:   Issuer,
		Sub:   Issuer,
		Aud:   audience{aud},
		Exp:   now.Add(ToolLifetime).Unix(),
		Nbf:   now.Unix(),
		Iat:   now.Unix(),
		Scope: scope,
		Act:   tokenAct{Sub: Issuer},
	}
	return s.sign(claims)
}

// SignCompact signs payload as a compact JWS with the current key, under the
// given protected typ, and returns the serialized token. It exists for the
// runtime's other token types, such as App call tokens, that share this key
// pair but not the tool-token claim shape. It always uses the current key and
// never the previous one, so a fresh token verifies under the key the JWKS
// publishes first.
func (s *Signer) SignCompact(typ string, payload []byte) (string, error) {
	if err := s.check(); err != nil {
		return "", err
	}
	if typ == "" {
		return "", errors.New("toolauth: typ is required")
	}
	opts := (&jose.SignerOptions{}).WithHeader("kid", s.current.kid)
	opts.ExtraHeaders[jose.HeaderKey("typ")] = typ
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.EdDSA, Key: s.current.key}, opts)
	if err != nil {
		return "", fmt.Errorf("toolauth: signer: %w", err)
	}
	signed, err := signer.Sign(payload)
	if err != nil {
		return "", fmt.Errorf("toolauth: sign: %w", err)
	}
	raw, err := signed.CompactSerialize()
	if err != nil {
		return "", fmt.Errorf("toolauth: serialize: %w", err)
	}
	return raw, nil
}

// mintAt is Mint with an explicit clock, so a test can create an expired token
// without sleeping.
func (s *Signer) mintAt(now time.Time, run authn.RunClaims, act Act, target, tool string) (string, error) {
	now = now.UTC()
	claims := tokenClaims{
		Iss:    Issuer,
		Sub:    run.Subject,
		Aud:    audience{target},
		Exp:    now.Add(ToolLifetime).Unix(),
		Nbf:    now.Unix(),
		Iat:    now.Unix(),
		Tenant: run.Tenant,
		Space:  run.Space,
		Thread: run.Thread,
		Label:  run.Label,
		Roles:  append([]string(nil), run.Roles...),
		Scope:  tool,
		Act: tokenAct{
			Sub:    Issuer,
			Run:    act.Run,
			Thread: act.Thread,
		},
	}
	return s.sign(claims)
}

// check reports whether the signer itself can mint. A nil signer or a missing
// key is a configuration error, never a reason to issue an unsigned token.
func (s *Signer) check() error {
	if s == nil || len(s.current.key) != ed25519.PrivateKeySize {
		return errors.New("toolauth: no signing key configured")
	}
	if s.current.kid == "" {
		return errors.New("toolauth: no signing key id configured")
	}
	return nil
}

// sign marshals and signs one claim set. The error never includes the payload.
func (s *Signer) sign(claims tokenClaims) (string, error) {
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("toolauth: marshal claims: %w", err)
	}
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.EdDSA, Key: s.current.key},
		(&jose.SignerOptions{}).WithHeader("kid", s.current.kid),
	)
	if err != nil {
		return "", fmt.Errorf("toolauth: signer: %w", err)
	}
	signed, err := signer.Sign(payload)
	if err != nil {
		return "", fmt.Errorf("toolauth: sign: %w", err)
	}
	raw, err := signed.CompactSerialize()
	if err != nil {
		return "", fmt.Errorf("toolauth: serialize: %w", err)
	}
	return raw, nil
}

// validRunClaims checks every value that becomes a claim or a trusted header.
// Subject, tenant, space and thread are identifiers the rest of the system
// embeds in subjects, buckets and keys, so they pass the same validator.
func validRunClaims(run authn.RunClaims) error {
	for _, id := range []struct{ name, value string }{
		{"subject", run.Subject},
		{"tenant", run.Tenant},
		{"thread", run.Thread},
	} {
		if !natsx.ValidID(id.value) {
			return fmt.Errorf("toolauth: %s: %w", id.name, natsx.ErrInvalidID)
		}
	}
	// space is optional (erratum E-4); a non-empty value must still be a valid
	// identifier.
	if run.Space != "" && !natsx.ValidID(run.Space) {
		return fmt.Errorf("toolauth: space: %w", natsx.ErrInvalidID)
	}
	for _, role := range run.Roles {
		if !natsx.ValidID(role) {
			return fmt.Errorf("toolauth: role: %w", natsx.ErrInvalidID)
		}
	}
	return nil
}

// claimPattern is deliberately broader than natsx.ValidID: an MCP server-side
// tool name may contain '.' (for example "notes.list"), and a gateway target
// may contain a hyphen. It still excludes whitespace and control characters,
// so neither can smuggle a second value into a CEL comparison or a log line.
var claimPattern = regexp.MustCompile(`^[A-Za-z0-9_.:/-]{1,256}$`)

// validClaim reports whether s is safe as an aud or scope value.
func validClaim(s string) bool { return claimPattern.MatchString(s) }

// ToolVerifier checks tool tokens against the runtime's JWKS. It is safe for
// concurrent use; the key set is cached and refreshed when a token names an
// unknown kid.
type ToolVerifier struct {
	jwksURL  string
	audience string
	client   *http.Client

	mu          sync.Mutex
	cached      *jose.JSONWebKeySet
	lastRefresh time.Time
}

// NewToolVerifier returns a verifier for tokens minted by the runtime for one
// audience (a gateway target name, or "toolsd" for a direct server). Keys are
// fetched on the first Verify, so a server can start before the runtime
// publishes its JWKS.
func NewToolVerifier(jwksURL, audience string) *ToolVerifier {
	return &ToolVerifier{
		jwksURL:  jwksURL,
		audience: audience,
		client: &http.Client{
			Timeout: jwksTimeout,
			// A redirect could send the fetch somewhere the operator did not
			// configure. Refusing it turns a 3xx into a failed status.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// Verify checks raw as a complete tool token and returns the identity it proves.
// A nil verifier, or one without a JWKS URL or audience, refuses every token:
// neither is a configuration that can safely accept one.
func (v *ToolVerifier) Verify(ctx context.Context, raw string) (ToolClaims, error) {
	if v == nil || v.jwksURL == "" || v.audience == "" {
		return ToolClaims{}, ErrInvalidToolToken
	}

	signed, err := jose.ParseSignedCompact(raw, allowedAlgorithms)
	if err != nil {
		return ToolClaims{}, ErrInvalidToolToken
	}
	if len(signed.Signatures) != 1 {
		return ToolClaims{}, ErrInvalidToolToken
	}
	sig := signed.Signatures[0]
	if jose.SignatureAlgorithm(sig.Header.Algorithm) != jose.EdDSA {
		return ToolClaims{}, ErrInvalidToolToken
	}
	kid := sig.Header.KeyID
	if kid == "" {
		return ToolClaims{}, ErrInvalidToolToken
	}

	keys, err := v.keys(ctx, kid)
	if err != nil {
		return ToolClaims{}, err
	}
	payload, ok := verifyWithAny(signed, keys, kid)
	if !ok {
		return ToolClaims{}, ErrInvalidToolToken
	}

	var c tokenClaims
	if err := json.Unmarshal(payload, &c); err != nil {
		return ToolClaims{}, ErrInvalidToolToken
	}
	return v.claimsFrom(c)
}

// claimsFrom validates a decoded token and maps it onto ToolClaims. It returns
// the same sentinel for every reason a token is not usable, without saying
// which.
func (v *ToolVerifier) claimsFrom(c tokenClaims) (ToolClaims, error) {
	if c.Iss != Issuer || !c.Aud.contains(v.audience) {
		return ToolClaims{}, ErrInvalidToolToken
	}
	if c.Act.Sub != Issuer || c.Scope == "" || !validClaim(c.Scope) {
		return ToolClaims{}, ErrInvalidToolToken
	}
	if c.Exp == 0 || c.Iat == 0 {
		return ToolClaims{}, ErrInvalidToolToken
	}

	now := time.Now()
	exp := time.Unix(c.Exp, 0)
	iat := time.Unix(c.Iat, 0)
	if now.After(exp.Add(ClockSkew)) {
		return ToolClaims{}, ErrInvalidToolToken
	}
	if c.Nbf != 0 && time.Unix(c.Nbf, 0).After(now.Add(ClockSkew)) {
		return ToolClaims{}, ErrInvalidToolToken
	}
	if iat.After(now.Add(ClockSkew)) {
		return ToolClaims{}, ErrInvalidToolToken
	}
	if lifetime := exp.Sub(iat); lifetime <= 0 || lifetime > ToolLifetime {
		return ToolClaims{}, ErrInvalidToolToken
	}

	if c.Act.Run != "" {
		// A user token must carry the complete identity the tool server needs.
		// Space may be empty (erratum E-4); a non-empty one is checked below.
		if c.Sub == "" || c.Tenant == "" || c.Thread == "" || c.Act.Thread == "" {
			return ToolClaims{}, ErrInvalidToolToken
		}
		if c.Act.Thread != c.Thread {
			return ToolClaims{}, ErrInvalidToolToken
		}
	}
	for _, id := range []struct{ value string }{
		{c.Sub}, {c.Tenant}, {c.Space}, {c.Thread}, {c.Act.Run}, {c.Act.Thread},
	} {
		if id.value != "" && !natsx.ValidID(id.value) {
			return ToolClaims{}, ErrInvalidToolToken
		}
	}

	return ToolClaims{
		Issuer:     c.Iss,
		Subject:    c.Sub,
		Tenant:     c.Tenant,
		Space:      c.Space,
		Thread:     c.Thread,
		Label:      c.Label,
		Roles:      append([]string(nil), c.Roles...),
		Run:        c.Act.Run,
		ActSubject: c.Act.Sub,
		Target:     v.audience,
		Scope:      c.Scope,
		ExpiresAt:  exp,
		IssuedAt:   iat,
	}, nil
}

// verifyWithAny tries every published key with the token's kid. More than one
// is possible while a key is being rotated under the same id; the first
// signature that verifies wins.
func verifyWithAny(signed *jose.JSONWebSignature, keys jose.JSONWebKeySet, kid string) ([]byte, bool) {
	for _, key := range keys.Key(kid) {
		if key.Key == nil {
			continue
		}
		if payload, err := signed.Verify(key); err == nil {
			return payload, true
		}
	}
	return nil, false
}

// keys returns the cached set, fetching it when there is none. An unknown kid
// triggers at most one refresh a minute.
func (v *ToolVerifier) keys(ctx context.Context, kid string) (jose.JSONWebKeySet, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	hadCache := v.cached != nil
	known := hadCache && len(v.cached.Key(kid)) > 0
	if hadCache && (known || !v.refreshAllowed()) {
		return *v.cached, nil
	}

	set, err := v.fetch(ctx)
	if err != nil {
		return jose.JSONWebKeySet{}, err
	}
	v.cached = &set
	if hadCache {
		v.lastRefresh = time.Now()
	}
	return set, nil
}

// refreshAllowed reports whether an unknown kid may cause a fetch now. It is
// called with v.mu held.
func (v *ToolVerifier) refreshAllowed() bool {
	return v.lastRefresh.IsZero() || time.Since(v.lastRefresh) >= jwksRefreshMin
}

// fetch downloads and decodes the runtime's key set.
func (v *ToolVerifier) fetch(ctx context.Context) (jose.JSONWebKeySet, error) {
	u, err := url.Parse(v.jwksURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return jose.JSONWebKeySet{}, fmt.Errorf("toolauth: jwks url: %w", ErrInvalidToolToken)
	}
	ctx, cancel := context.WithTimeout(ctx, jwksTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.jwksURL, nil)
	if err != nil {
		return jose.JSONWebKeySet{}, fmt.Errorf("toolauth: jwks request: %w", err)
	}
	res, err := v.client.Do(req)
	if err != nil {
		return jose.JSONWebKeySet{}, fmt.Errorf("toolauth: jwks fetch: %w", err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return jose.JSONWebKeySet{}, fmt.Errorf("toolauth: jwks fetch: status %d", res.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, jwksMaxBytes+1))
	if err != nil {
		return jose.JSONWebKeySet{}, fmt.Errorf("toolauth: jwks read: %w", err)
	}
	if len(body) > jwksMaxBytes {
		return jose.JSONWebKeySet{}, errors.New("toolauth: jwks: key set exceeds the size limit")
	}
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(body, &set); err != nil {
		return jose.JSONWebKeySet{}, fmt.Errorf("toolauth: jwks decode: %w", err)
	}
	if len(set.Keys) == 0 {
		return jose.JSONWebKeySet{}, errors.New("toolauth: jwks: no keys published")
	}
	return set, nil
}

// parseWithPrevious is used by the key loader. It is here so the wire shape of
// a token and the shape of the key file stay in one package.
func parseWithPrevious(current ed25519.PrivateKey, currentKID string, previous ed25519.PrivateKey, previousKID string) *Signer {
	s := NewSigner(current, currentKID)
	if previous != nil {
		s = s.WithPrevious(previous, previousKID)
	}
	return s
}

// tokenClaims is the wire form of a tool token. exp, nbf and iat are seconds
// since the epoch, as RFC 7519 defines them.
type tokenClaims struct {
	Iss    string   `json:"iss"`
	Sub    string   `json:"sub"`
	Aud    audience `json:"aud"`
	Exp    int64    `json:"exp"`
	Nbf    int64    `json:"nbf,omitempty"`
	Iat    int64    `json:"iat"`
	Tenant string   `json:"tenant,omitempty"`
	Space  string   `json:"space,omitempty"`
	Thread string   `json:"thread,omitempty"`
	Label  string   `json:"label,omitempty"`
	Roles  []string `json:"roles,omitempty"`
	Scope  string   `json:"scope"`
	Act    tokenAct `json:"act"`
}

// tokenAct is the RFC 8693 actor claim. The runtime is always the actor; a
// user's call also names the run and thread the token was derived from.
type tokenAct struct {
	Sub    string `json:"sub"`
	Run    string `json:"run,omitempty"`
	Thread string `json:"thread,omitempty"`
}

// audience accepts both RFC 7519 forms: a string or an array of strings.
type audience []string

// UnmarshalJSON decodes either an aud string or an aud array.
func (a *audience) UnmarshalJSON(data []byte) error {
	var one string
	if err := json.Unmarshal(data, &one); err == nil {
		*a = audience{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(data, &many); err != nil {
		return err
	}
	*a = many
	return nil
}

// contains reports whether want is one of the token's audiences.
func (a audience) contains(want string) bool {
	for _, got := range a {
		if got == want {
			return true
		}
	}
	return false
}
