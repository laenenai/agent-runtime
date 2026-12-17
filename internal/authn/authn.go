// Package authn verifies the run token the user's app issues (design §17a).
//
// The app authenticates its user, then signs one short-lived JWT per run and
// publishes its public keys at a JWKS URL. The runtime is the verifier: it
// never issues a run token, and it holds no shared secret. A run token is the
// only thing that establishes who and which tenant, space and thread a caller
// is, so every check here fails closed:
//
//   - only EdDSA, ES256 and RS256 are accepted; "none" and HS* are refused
//     before a signature is even attempted, which is what prevents the
//     algorithm-confusion attack of signing with a published public key;
//   - the signature must verify against a key the app's JWKS publishes;
//   - iss must be the configured app, aud must be this runtime and no other
//     service (a tool token, which has the same fields and a different aud, is
//     refused here);
//   - exp, nbf and iat are checked with thirty seconds of clock skew, and the
//     token's whole lifetime may not exceed fifteen minutes;
//   - tenant, space, thread, subject and jti must be identifiers this system
//     can safely embed in a subject, a bucket or a key (natsx.ValidID);
//   - the jti must be one the replay cache has not seen, so a captured token
//     cannot be presented twice, also at a second gateway replica.
//
// Every refusal is the same sentinel error. A verifier that explains why a
// token was refused hands an attacker a dimension to search along, so the
// reason is deliberately not part of the value returned across the trust
// boundary.
//
// Invariant: no method here logs or returns the token, its signature or a
// skill's URL. Skill URLs are bearer credentials (design §9).
package authn

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/laenenai/agent-runtime/internal/natsx"
)

// Audience is the aud every run token must carry. A token minted for any other
// service — including the runtime's own tool tokens — is refused.
const Audience = "agent-runtime"

const (
	// MaxLifetime is the longest a run token may live. The app is expected to
	// mint one per run, not one per session.
	MaxLifetime = 15 * time.Minute
	// ClockSkew is how far a token's exp, nbf or iat may disagree with this
	// machine's clock.
	ClockSkew = 30 * time.Second

	// jwksRefreshMin bounds how often an unknown kid triggers a fetch, so a
	// caller cannot make the gateway hammer the app's JWKS endpoint.
	jwksRefreshMin = time.Minute
	// jwksMaxBytes caps the key set a JWKS endpoint may return.
	jwksMaxBytes = 1 << 20
	// jwksTimeout bounds one fetch. A JWKS endpoint that hangs must not hold a
	// request open.
	jwksTimeout = 10 * time.Second
)

// ErrInvalidToken is returned for every token this package refuses: a bad
// algorithm, a bad signature, the wrong issuer or audience, a time outside the
// window, an over-long lifetime, an unknown kid, a malformed identifier or a
// reused jti. It never names which check failed.
var ErrInvalidToken = errors.New("authn: invalid run token")

// allowedAlgorithms is the run token's signature allowlist. The app may choose
// any of the three its library supports; symmetric algorithms are refused
// because the verifier holds a public key, and "none" because it is not a
// signature.
var allowedAlgorithms = []jose.SignatureAlgorithm{jose.EdDSA, jose.ES256, jose.RS256}

// ReplayCache records the replay key of every token accepted, so the same
// token cannot be used twice. The key is derived from the issuer and the jti,
// so an app's jti never collides with another app's. The production
// implementation is a NATS KV bucket shared by every gateway replica.
type ReplayCache interface {
	// Seen reports whether key has been recorded, and records it until the
	// given time when it has not. A cache error must be treated as a refusal:
	// a verifier that cannot check for replay must not accept the token.
	Seen(ctx context.Context, key string, until time.Time) (bool, error)
}

// SkillRef is one skill a run token allows, as the app approved it. Hash is the
// bundle's canonical hash; URL is a signed, expiring download link.
//
// URL is a bearer credential: it is never logged, never shown to a model and
// never written to an event or audit record (design §9). The type controls its
// fmt renderings for that reason. Its JSON form is not redacted because a
// SkillRef is serialized to the runtime as part of the run's input; callers
// must not log the claims instead.
type SkillRef struct {
	Name string `json:"name"`
	Hash string `json:"hash"`
	URL  string `json:"url"`
}

// String implements fmt.Stringer.
func (s SkillRef) String() string { return s.redacted() }

// GoString implements fmt.GoStringer for %#v.
func (s SkillRef) GoString() string { return s.redacted() }

// Format implements fmt.Formatter so every verb (%d, %x, ...) renders the
// placeholder rather than reflecting into the URL.
func (s SkillRef) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, s.redacted())
}

// redacted names the type and the skill, and never the URL or its length.
func (s SkillRef) redacted() string {
	return fmt.Sprintf("authn.SkillRef{name:%q hash:%q url:redacted}", s.Name, s.Hash)
}

// LogValue implements slog.LogValuer, so a skill is redacted in a structured
// log line as well as in a formatted one.
func (s SkillRef) LogValue() slog.Value { return slog.StringValue(s.redacted()) }

// RunClaims is the verified identity one run token carries. It is the runtime's
// whole picture of the caller: there is no session, no user lookup and no
// second source for tenant, space or roles.
type RunClaims struct {
	Issuer  string
	Subject string
	Tenant  string
	Space   string
	Thread  string
	Label   string
	JTI     string
	Roles   []string
	Skills  []SkillRef
	// ExpiresAt and IssuedAt are the token's exp and iat. The runtime does not
	// trust either beyond the checks Verify already made.
	ExpiresAt time.Time
	IssuedAt  time.Time
}

// String implements fmt.Stringer.
func (c RunClaims) String() string { return c.redacted() }

// GoString implements fmt.GoStringer for %#v.
func (c RunClaims) GoString() string { return c.redacted() }

// Format implements fmt.Formatter, so a claims value is redacted under every
// verb rather than reflected.
func (c RunClaims) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, c.redacted())
}

// LogValue implements slog.LogValuer. A run's claims are never logged by the
// runtime today; this keeps a future log line from carrying a skill's URL.
func (c RunClaims) LogValue() slog.Value { return slog.StringValue(c.redacted()) }

// redacted names the type and the identity fields an operator may see. Skills
// are redacted wholesale: a signed URL is the credential, and the hash names an
// approved version without revealing it.
func (c RunClaims) redacted() string {
	return fmt.Sprintf(
		"authn.RunClaims{issuer:%q subject:%q tenant:%q space:%q thread:%q roles:%v skills:redacted}",
		c.Issuer, c.Subject, c.Tenant, c.Space, c.Thread, c.Roles)
}

// Verifier checks run tokens against one app's JWKS. It is safe for concurrent
// use; the key set is cached and refreshed when a token names an unknown kid.
type Verifier struct {
	jwksURL  string
	issuer   string
	audience string
	replay   ReplayCache
	client   *http.Client

	mu sync.Mutex
	// cached is the last key set the app published. Nil means no fetch has
	// happened yet.
	cached *jose.JSONWebKeySet
	// lastRefresh is when an unknown kid last caused a fetch. The initial load
	// is not a refresh, so a key rotated immediately after start-up is picked
	// up; after that, at most one refresh a minute.
	lastRefresh time.Time
}

// NewVerifier returns a verifier for the app publishing jwksURL, issuing iss,
// and minting tokens for runtimeAudience. Keys are fetched on the first Verify,
// not here: a JWKS endpoint that is down at start-up must not stop the process
// from starting, and no token has to be accepted until one arrives.
func NewVerifier(jwksURL, issuer, audience string, replay ReplayCache) *Verifier {
	return &Verifier{
		jwksURL:  jwksURL,
		issuer:   issuer,
		audience: audience,
		replay:   replay,
		client: &http.Client{
			Timeout: jwksTimeout,
			// A redirect could send the fetch somewhere the operator did not
			// configure. Refusing it turns a 3xx into a failed status instead.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// Verify checks raw as a complete run token and returns the identity it proves.
// A nil Verifier, or one without a replay cache, refuses every token: neither
// is a configuration that can safely accept one.
func (v *Verifier) Verify(ctx context.Context, raw string) (RunClaims, error) {
	if v == nil || v.replay == nil || v.jwksURL == "" {
		return RunClaims{}, ErrInvalidToken
	}

	signed, err := jose.ParseSignedCompact(raw, allowedAlgorithms) // JWTs are compact; JSON serialization is refused
	if err != nil {
		// The parse error can describe the input, so it is not wrapped.
		return RunClaims{}, ErrInvalidToken
	}
	if len(signed.Signatures) != 1 {
		return RunClaims{}, ErrInvalidToken
	}
	sig := signed.Signatures[0]
	if !allowedAlgorithm(jose.SignatureAlgorithm(sig.Header.Algorithm)) {
		return RunClaims{}, ErrInvalidToken
	}
	kid := sig.Header.KeyID
	if kid == "" {
		return RunClaims{}, ErrInvalidToken
	}

	keys, err := v.keys(ctx, kid)
	if err != nil {
		return RunClaims{}, err
	}
	payload, ok := verifyWithAny(signed, keys, kid)
	if !ok {
		return RunClaims{}, ErrInvalidToken
	}

	var c tokenClaims
	if err := json.Unmarshal(payload, &c); err != nil {
		return RunClaims{}, ErrInvalidToken
	}
	claims, ok := v.claimsFrom(c)
	if !ok {
		return RunClaims{}, ErrInvalidToken
	}

	seen, err := v.replay.Seen(ctx, replayKey(claims.Issuer, claims.JTI), claims.ExpiresAt)
	if err != nil {
		// A cache failure is not the token's fault, but it is still a refusal:
		// without the cache a replayed token would be indistinguishable from a
		// fresh one.
		return RunClaims{}, fmt.Errorf("authn: replay cache: %w", err)
	}
	if seen {
		return RunClaims{}, ErrInvalidToken
	}
	return claims, nil
}

// replayKey is the store key for one token identifier. It commits to the
// issuer as well as the jti, so the same jti from two apps lands on two keys:
// one app can neither have its token refused because another app used the jti,
// nor burn another app's jti. The "app-" prefix names the namespace the lite
// verifier shares with every other gateway replica.
//
// The design writes the separator as "app:", but a JetStream KV key may only
// contain [-/_=.a-zA-Z0-9], so the wire form uses "-" and the per-issuer
// property is unchanged.
func replayKey(iss, jti string) string {
	sum := sha256.Sum256([]byte(iss + "\x00" + jti))
	return "app-" + hex.EncodeToString(sum[:])
}

// claimsFrom validates a decoded token and maps it onto RunClaims. It returns
// false for every reason a token is not usable, without saying which.
func (v *Verifier) claimsFrom(c tokenClaims) (RunClaims, bool) {
	if c.Iss != v.issuer || !c.Aud.contains(v.audience) {
		return RunClaims{}, false
	}
	if c.Exp == 0 || c.Iat == 0 {
		return RunClaims{}, false
	}

	now := time.Now()
	exp := time.Unix(c.Exp, 0)
	iat := time.Unix(c.Iat, 0)
	if now.After(exp.Add(ClockSkew)) {
		return RunClaims{}, false
	}
	if c.Nbf != 0 && time.Unix(c.Nbf, 0).After(now.Add(ClockSkew)) {
		return RunClaims{}, false
	}
	if iat.After(now.Add(ClockSkew)) {
		return RunClaims{}, false
	}
	if lifetime := exp.Sub(iat); lifetime <= 0 || lifetime > MaxLifetime {
		return RunClaims{}, false
	}

	// Every one of these becomes part of a NATS subject, a bucket or key, a
	// Restate key or a trusted tool header, so each is an identifier the rest
	// of the system can carry.
	for _, id := range []struct{ name, value string }{
		{"subject", c.Sub},
		{"tenant", c.Tenant},
		{"space", c.Space},
		{"thread", c.Thread},
		{"jti", c.JTI},
	} {
		if !natsx.ValidID(id.value) {
			return RunClaims{}, false
		}
	}

	return RunClaims{
		Issuer:    c.Iss,
		Subject:   c.Sub,
		Tenant:    c.Tenant,
		Space:     c.Space,
		Thread:    c.Thread,
		Label:     c.Label,
		JTI:       c.JTI,
		Roles:     c.Roles,
		Skills:    c.Skills,
		ExpiresAt: exp,
		IssuedAt:  iat,
	}, true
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
// triggers at most one refresh a minute; a refresh that is too soon leaves the
// cached set in place, so the caller's lookup simply fails.
func (v *Verifier) keys(ctx context.Context, kid string) (jose.JSONWebKeySet, error) {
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
	// Only an unknown kid's refresh is rate-limited; the initial load is not,
	// so a key rotated right after start-up is still picked up at once.
	if hadCache {
		v.lastRefresh = time.Now()
	}
	return set, nil
}

// refreshAllowed reports whether an unknown kid may cause a fetch now. It is
// called with v.mu held.
func (v *Verifier) refreshAllowed() bool {
	return v.lastRefresh.IsZero() || time.Since(v.lastRefresh) >= jwksRefreshMin
}

// fetch downloads and decodes the app's key set.
func (v *Verifier) fetch(ctx context.Context) (jose.JSONWebKeySet, error) {
	u, err := url.Parse(v.jwksURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return jose.JSONWebKeySet{}, fmt.Errorf("authn: jwks url: %w", ErrInvalidToken)
	}
	ctx, cancel := context.WithTimeout(ctx, jwksTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.jwksURL, nil)
	if err != nil {
		return jose.JSONWebKeySet{}, fmt.Errorf("authn: jwks request: %w", err)
	}
	res, err := v.client.Do(req)
	if err != nil {
		return jose.JSONWebKeySet{}, fmt.Errorf("authn: jwks fetch: %w", err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return jose.JSONWebKeySet{}, fmt.Errorf("authn: jwks fetch: status %d", res.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, jwksMaxBytes+1))
	if err != nil {
		return jose.JSONWebKeySet{}, fmt.Errorf("authn: jwks read: %w", err)
	}
	if len(body) > jwksMaxBytes {
		return jose.JSONWebKeySet{}, errors.New("authn: jwks: key set exceeds the size limit")
	}
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(body, &set); err != nil {
		return jose.JSONWebKeySet{}, fmt.Errorf("authn: jwks decode: %w", err)
	}
	if len(set.Keys) == 0 {
		return jose.JSONWebKeySet{}, errors.New("authn: jwks: no keys published")
	}
	return set, nil
}

// allowedAlgorithm reports whether alg is on the run token allowlist.
func allowedAlgorithm(alg jose.SignatureAlgorithm) bool {
	for _, a := range allowedAlgorithms {
		if alg == a {
			return true
		}
	}
	return false
}

// tokenClaims is the wire form of a run token. exp, nbf and iat are seconds
// since the epoch, as RFC 7519 defines them.
type tokenClaims struct {
	Iss    string     `json:"iss"`
	Sub    string     `json:"sub"`
	Aud    audience   `json:"aud"`
	Exp    int64      `json:"exp"`
	Nbf    int64      `json:"nbf"`
	Iat    int64      `json:"iat"`
	JTI    string     `json:"jti"`
	Tenant string     `json:"tenant"`
	Space  string     `json:"space"`
	Thread string     `json:"thread"`
	Label  string     `json:"label"`
	Roles  []string   `json:"roles"`
	Skills []SkillRef `json:"skills"`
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
