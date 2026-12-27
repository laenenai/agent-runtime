// Package callbacks wraps the generated Connect callback handlers with
// runtime call-token verification. It is the app's server side: one handler
// per capability, each answering unauthenticated without invoking the app's
// implementation when the call token is missing, malformed, expired or for
// another audience, scope or actor.
//
// Invariant: every callback call is verified against the runtime key set
// pinned for the deployment before any application code runs. A JWKS is
// fetched once, and an unknown kid may trigger at most one refetch per minute
// (contract §2.7). Refusals are a single generic unauthenticated error: no
// token, key, URL or claim value appears in an error or log line.
package callbacks

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/laenenai/agent-runtime/sdk/go/core"
)

const (
	fetchTimeout        = 5 * time.Second
	maxJWKSBytes        = 1 << 20
	jwksRefetchInterval = 60 * time.Second
)

var (
	errJWKSFetch     = errors.New("callbacks: runtime JWKS fetch failed")
	errUnknownKid    = errors.New("callbacks: unknown key id")
	errBadCallToken  = errors.New("callbacks: the call token was refused")
	errBadHandlerCfg = errors.New("callbacks: invalid handler configuration")
)

// VerifierConfig configures call-token verification for one runtime
// deployment. Issuer is the app's issuer id (the expected app claim is its
// ap_ key), DeploymentID is the runtime deployment id (the token iss) and
// JWKSURL is the deployment's pinned key set.
type VerifierConfig struct {
	Issuer       string
	DeploymentID string
	JWKSURL      string
	// HTTPClient fetches the JWKS. Nil uses a client with a 5 s timeout and no
	// redirects.
	HTTPClient *http.Client
	// Now is the verifier's clock. Nil means time.Now.
	Now func() time.Time
}

// Verifier verifies runtime call tokens and caches the deployment's JWKS.
// It is safe for concurrent use.
type Verifier struct {
	issuer       string
	deploymentID string
	jwksURL      string
	client       *http.Client
	nowFunc      func() time.Time

	mu          sync.Mutex
	keys        core.JWKSet
	haveKeys    bool
	attempted   bool
	lastAttempt time.Time
}

// NewVerifier validates cfg and returns a verifier. It performs no I/O; the
// first token verification fetches the JWKS.
func NewVerifier(cfg VerifierConfig) (*Verifier, error) {
	if cfg.Issuer == "" || cfg.DeploymentID == "" || cfg.JWKSURL == "" {
		return nil, errBadHandlerCfg
	}
	u, err := url.Parse(cfg.JWKSURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
		return nil, errBadHandlerCfg
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{
			Timeout: fetchTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &Verifier{
		issuer:       cfg.Issuer,
		deploymentID: cfg.DeploymentID,
		jwksURL:      cfg.JWKSURL,
		client:       client,
		nowFunc:      now,
	}, nil
}

// tokenKind selects the token type a callback method accepts (contract §2.5,
// §2.7, §12d, §12f).
type tokenKind int

const (
	kindCall tokenKind = iota
	kindJobCall
	kindConnectCall
	kindSyncCall
)

// VerifyCall verifies a runtime-call+jwt for one audience, scope and act
// kind against the deployment's pinned, cached JWKS, exactly as the
// capability handlers do; every refusal is one opaque error that names no
// token, key, URL or claim value. Verifying the token is not the caller's
// whole job: the caller must still do its own app-state checks (contract
// §2.10) — visibility, stops, the live decision — before serving anything on
// the strength of the returned claims.
func (v *Verifier) VerifyCall(ctx context.Context, raw, audience, scope, actKind string) (Claims, error) {
	return v.verify(ctx, raw, kindCall, audience, scope, actKind)
}

func (v *Verifier) verify(ctx context.Context, raw string, kind tokenKind, audience, scope, actKind string) (Claims, error) {
	if v == nil || len(raw) == 0 || len(raw) > core.MaxTokenBytes {
		return Claims{}, errBadCallToken
	}
	kid, ok := tokenKid(raw)
	if !ok {
		return Claims{}, errBadCallToken
	}
	keys, err := v.keysForKid(ctx, kid)
	if err != nil {
		return Claims{}, errBadCallToken
	}
	expect := core.NewCallExpect(v.issuer, v.deploymentID, audience, scope, actKind)
	now := v.nowFunc()
	switch kind {
	case kindCall:
		claims, err := core.VerifyCallToken(raw, keys, expect, now)
		if err != nil {
			return Claims{}, errBadCallToken
		}
		return Claims{
			Issuer: claims.Iss, App: claims.App, Sub: claims.Sub, Tenant: claims.Tenant,
			Space: claims.Space, Thread: claims.Thread, MJTI: claims.MJTI, Scope: claims.Scope,
			JTI: claims.JTI, Agent: claims.Agent, Grant: claims.Grant, Act: claims.Act,
			IAT: claims.IAT, EXP: claims.EXP,
		}, nil
	case kindJobCall:
		claims, err := core.VerifyJobCallToken(raw, keys, expect, now)
		if err != nil {
			return Claims{}, errBadCallToken
		}
		return Claims{
			Issuer: claims.Iss, App: claims.App, Tenant: claims.Tenant, Job: claims.Job,
			Scope: claims.Scope, JTI: claims.JTI, Act: claims.Act, IAT: claims.IAT, EXP: claims.EXP,
		}, nil
	case kindConnectCall:
		claims, err := core.VerifyConnectCallToken(raw, keys, expect, now)
		if err != nil {
			return Claims{}, errBadCallToken
		}
		return Claims{
			Issuer: claims.Iss, App: claims.App, Tenant: claims.Tenant, Intent: claims.Intent,
			Scope: claims.Scope, JTI: claims.JTI, Act: claims.Act, IAT: claims.IAT, EXP: claims.EXP,
		}, nil
	case kindSyncCall:
		claims, err := core.VerifySyncCallToken(raw, keys, expect, now)
		if err != nil {
			return Claims{}, errBadCallToken
		}
		return Claims{
			Issuer: claims.Iss, App: claims.App, Scope: claims.Scope, JTI: claims.JTI,
			Act: claims.Act, IAT: claims.IAT, EXP: claims.EXP,
		}, nil
	default:
		return Claims{}, errBadCallToken
	}
}

// keysForKid returns the cached JWKS when it has kid. Otherwise it refetches
// at most once per minute: a burst of unknown kids causes one fetch, not one
// fetch per request (contract §2.7).
func (v *Verifier) keysForKid(ctx context.Context, kid string) (core.JWKSet, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	now := v.nowFunc()
	if v.haveKeys && hasKid(v.keys, kid) {
		return v.keys, nil
	}
	if v.attempted && now.Sub(v.lastAttempt) < jwksRefetchInterval {
		return core.JWKSet{}, errUnknownKid
	}
	wasHaveKeys := v.haveKeys
	v.attempted = true
	v.lastAttempt = now
	keys, err := v.fetch(ctx)
	if err != nil {
		return core.JWKSet{}, err
	}
	v.keys = keys
	v.haveKeys = true
	// The initial fetch is not an unknown-kid refetch; unlock one refetch for
	// a rotating key immediately, then keep the one-per-minute bound.
	if !wasHaveKeys {
		v.attempted = false
	}
	return keys, nil
}

func (v *Verifier) fetch(ctx context.Context) (core.JWKSet, error) {
	fetchCtx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(fetchCtx, http.MethodGet, v.jwksURL, nil)
	if err != nil {
		return core.JWKSet{}, errJWKSFetch
	}
	res, err := v.client.Do(req)
	if err != nil {
		return core.JWKSet{}, errJWKSFetch
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return core.JWKSet{}, errJWKSFetch
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, maxJWKSBytes+1))
	if err != nil || len(body) > maxJWKSBytes {
		return core.JWKSet{}, errJWKSFetch
	}
	var set core.JWKSet
	if err := json.Unmarshal(body, &set); err != nil || len(set.Keys) == 0 {
		return core.JWKSet{}, errJWKSFetch
	}
	return set, nil
}

func hasKid(keys core.JWKSet, kid string) bool {
	for _, key := range keys.Keys {
		if key.Kid == kid {
			return true
		}
	}
	return false
}

func tokenKid(raw string) (string, bool) {
	headerPart, _, found := strings.Cut(raw, ".")
	if !found || headerPart == "" {
		return "", false
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(headerPart)
	if err != nil {
		return "", false
	}
	var header struct {
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(headerJSON, &header); err != nil || header.Kid == "" {
		return "", false
	}
	return header.Kid, true
}
