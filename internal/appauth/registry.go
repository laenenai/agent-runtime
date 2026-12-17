// Package appauth verifies the objects App signs for a runtime deployment: the
// thread settings document, the message token, approval commands and control
// commands. This file holds the checks every one of them shares; later
// increments add each object's own claim rules.
//
// The runtime is always the verifier: it holds no App signing key, only the
// pinned JWKS URL of each configured issuer. Every check fails closed:
//
//   - only ES256 is accepted; "none", HS* and asymmetric algorithms App does
//     not use are refused before a signature is attempted;
//   - jku, x5u, x5c and jwk headers are ignored, and a crit header is refused;
//   - the signature must verify against the key set pinned for iss, never a URL
//     the token names;
//   - typ must be the type the caller expects, so a settings document cannot
//     stand in for a message token;
//   - aud must be this deployment id, so an object leaked from one deployment
//     cannot drive a thread at another;
//   - iat, exp and nbf obey the contract's ±60 s leeway and per-object lifetime.
//
// Every refusal is ErrRefused. A verifier that names the check that failed
// hands an attacker a dimension to search along, so the reason is not part of
// the value crossing the trust boundary. Invariant: no method here logs or
// returns a token, a signature, a settings payload or a ctx value.
package appauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"gopkg.in/yaml.v3"
)

const (
	// Leeway is the clock skew allowed on every iat, nbf and exp check.
	Leeway = 60 * time.Second
	// MaxTokenBytes is the largest encoded token the runtime accepts.
	MaxTokenBytes = 2048
	// MaxSettingsBytes is the largest encoded thread settings document the
	// runtime accepts. It is larger than a token because the document carries
	// the full settings payload.
	MaxSettingsBytes = 8192
)

const (
	jwksRefreshMin = time.Minute
	// jwksRefreshTTL is how long a cached key set is trusted before it is
	// refetched, so a key App removed stops verifying.
	jwksRefreshTTL = 10 * time.Minute
	// jwksMaxAge is the hard limit: a set this old is never served, even when
	// the refetch fails. This bounds how long a removed key can survive.
	jwksMaxAge   = 60 * time.Minute
	jwksMaxBytes = 1 << 20
	jwksTimeout  = 10 * time.Second
)

// ErrRefused is returned for every object this package refuses. It never names
// which check failed.
var ErrRefused = errors.New("appauth: refused")

// deploymentPattern is the configured deployment id's shape (contract §2.2).
var deploymentPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

// Issuer is one accepted App issuer. DeploymentID is the aud every object from
// this issuer must carry, and ClientCertSHA256 pins the certificate App presents
// for the RPCs that need caller authentication as defence in depth.
type Issuer struct {
	Iss              string
	JWKSURL          string
	DeploymentID     string
	ClientCertSHA256 string
	Typs             []string
	Dev              bool
}

// Registry holds the configured issuers and their cached key sets. It is safe
// for concurrent use.
type Registry struct {
	issuers map[string]*issuerEntry
}

// issuerEntry is one issuer's configuration plus the state of its JWKS cache.
type issuerEntry struct {
	Issuer

	mu sync.Mutex
	// cached is the last key set the issuer published. Nil means no fetch has
	// happened yet.
	cached *jose.JSONWebKeySet
	// fetchedAt is when cached was fetched. It drives the ten-minute refresh
	// and the one-hour hard limit.
	fetchedAt time.Time
	// lastRefresh is when a fetch was last attempted after the initial load.
	// The initial load is not a refresh, so a key rotated right after start-up
	// is still picked up; after that, at most one refresh a minute.
	lastRefresh time.Time
	client      *http.Client
}

// issuersConfig is the YAML file's shape.
type issuersConfig struct {
	DeploymentID string         `yaml:"deployment_id"`
	Issuers      []issuerConfig `yaml:"issuers"`
}

type issuerConfig struct {
	Iss              string   `yaml:"iss"`
	JWKSURL          string   `yaml:"jwks_url"`
	Typs             []string `yaml:"typs"`
	ClientCertSHA256 string   `yaml:"client_cert_sha256"`
	Dev              bool     `yaml:"dev"`
}

// LoadIssuers reads the issuer registry from path. A production registry
// refuses a dev issuer and an issuer without a client-cert pin: either would
// weaken the trust boundary in a deployment that has one.
func LoadIssuers(path string, production bool) (*Registry, error) {
	f, err := os.Open(path) // #nosec G304 -- the operator names this configuration file.
	if err != nil {
		return nil, fmt.Errorf("appauth: open issuers: %w", err)
	}
	defer func() { _ = f.Close() }()

	dec := yaml.NewDecoder(f)
	dec.KnownFields(true)
	var cfg issuersConfig
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("appauth: decode issuers: %w", err)
	}
	if err := cfg.validate(production); err != nil {
		return nil, err
	}

	r := &Registry{
		issuers: make(map[string]*issuerEntry, len(cfg.Issuers)),
	}
	for _, ic := range cfg.Issuers {
		r.issuers[ic.Iss] = &issuerEntry{
			Issuer: Issuer{
				Iss:              ic.Iss,
				JWKSURL:          ic.JWKSURL,
				DeploymentID:     cfg.DeploymentID,
				ClientCertSHA256: ic.ClientCertSHA256,
				Typs:             append([]string(nil), ic.Typs...),
				Dev:              ic.Dev,
			},
			client: newJWKSClient(),
		}
	}
	return r, nil
}

// Lookup returns the configuration for iss. It is safe on a nil Registry.
func (r *Registry) Lookup(iss string) (Issuer, bool) {
	if r == nil {
		return Issuer{}, false
	}
	e, ok := r.issuers[iss]
	if !ok {
		return Issuer{}, false
	}
	return e.Issuer, true
}

// validate refuses a registry the runtime cannot safely run with. Configuration
// errors are operator-facing, but they still wrap ErrRefused so a caller that
// treats every refusal alike keeps working.
func (c issuersConfig) validate(production bool) error {
	if !deploymentPattern.MatchString(c.DeploymentID) {
		return fmt.Errorf("appauth: deployment_id is invalid: %w", ErrRefused)
	}
	if len(c.Issuers) == 0 {
		return fmt.Errorf("appauth: no issuers configured: %w", ErrRefused)
	}
	seen := make(map[string]struct{}, len(c.Issuers))
	for i, ic := range c.Issuers {
		if ic.Iss == "" {
			return fmt.Errorf("appauth: issuers[%d]: iss is empty: %w", i, ErrRefused)
		}
		if _, dup := seen[ic.Iss]; dup {
			return fmt.Errorf("appauth: issuers[%d]: iss is duplicated: %w", i, ErrRefused)
		}
		seen[ic.Iss] = struct{}{}

		if !validJWKSURL(ic.JWKSURL) {
			return fmt.Errorf("appauth: issuers[%d]: jwks_url must be https, or http to a loopback host: %w", i, ErrRefused)
		}
		if len(ic.Typs) == 0 {
			return fmt.Errorf("appauth: issuers[%d]: typs is empty: %w", i, ErrRefused)
		}
		for _, typ := range ic.Typs {
			if !knownTyp(typ) {
				return fmt.Errorf("appauth: issuers[%d]: unknown typ: %w", i, ErrRefused)
			}
		}
		if production {
			if ic.Dev {
				return fmt.Errorf("appauth: issuers[%d]: dev issuer in production: %w", i, ErrRefused)
			}
			if ic.ClientCertSHA256 == "" {
				return fmt.Errorf("appauth: issuers[%d]: production requires client_cert_sha256: %w", i, ErrRefused)
			}
		}
	}
	return nil
}

// newJWKSClient returns the client every issuer's fetches use. A redirect
// could send a fetch somewhere the operator did not configure, so it is
// refused; the timeout stops a hung endpoint from holding a request open.
func newJWKSClient() *http.Client {
	return &http.Client{
		Timeout: jwksTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// validJWKSURL requires https, or plain http only to a loopback host so tests
// and the dev issuer can run without TLS. A public http JWKS would let anyone on
// the path replace App's keys.
func validJWKSURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	return u.Scheme == "http" && isLoopbackHost(u.Hostname())
}

func isLoopbackHost(host string) bool {
	switch strings.ToLower(host) {
	case "127.0.0.1", "::1", "localhost":
		return true
	default:
		return false
	}
}

// keys returns a key set that is safe to serve at now. A set is refetched once
// it is ten minutes old, and a failed refresh keeps serving the cached set only
// until it is an hour old; after that the verifier fails closed. An unknown kid
// is also a reason to refetch, but no more than once a minute either way.
func (e *issuerEntry) keys(ctx context.Context, kid string, now time.Time) (jose.JSONWebKeySet, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.cached == nil {
		set, err := e.fetch(ctx)
		if err != nil {
			return jose.JSONWebKeySet{}, err
		}
		e.cached = &set
		e.fetchedAt = now
		return set, nil
	}

	age := now.Sub(e.fetchedAt)
	known := len(e.cached.Key(kid)) > 0

	if age >= jwksMaxAge {
		// Never serve a set this old. Try one refresh, rate-limited like any
		// other, then refuse if it fails.
		if !e.refreshAllowed(now) {
			return jose.JSONWebKeySet{}, errors.New("appauth: jwks cache is too old")
		}
		set, err := e.fetch(ctx)
		e.lastRefresh = now
		if err != nil {
			return jose.JSONWebKeySet{}, err
		}
		e.cached = &set
		e.fetchedAt = now
		return set, nil
	}

	if known && age < jwksRefreshTTL {
		return *e.cached, nil
	}

	// The set is due for its TTL refresh, or the kid is unknown. At most one
	// fetch a minute; until then serve what is cached, and an unknown kid
	// simply fails the lookup.
	if !e.refreshAllowed(now) {
		return *e.cached, nil
	}
	set, err := e.fetch(ctx)
	e.lastRefresh = now
	if err != nil {
		// Still inside the hard limit, so the cached set may stand in.
		return *e.cached, nil
	}
	e.cached = &set
	e.fetchedAt = now
	return set, nil
}

// refreshAllowed reports whether a fetch may happen now. It is called with
// e.mu held.
func (e *issuerEntry) refreshAllowed(now time.Time) bool {
	return e.lastRefresh.IsZero() || now.Sub(e.lastRefresh) >= jwksRefreshMin
}

// fetch downloads and decodes the issuer's key set. Errors here carry no token
// or payload material; Verify collapses them to ErrRefused.
func (e *issuerEntry) fetch(ctx context.Context) (jose.JSONWebKeySet, error) {
	if !validJWKSURL(e.JWKSURL) {
		return jose.JSONWebKeySet{}, errors.New("appauth: jwks url is invalid")
	}
	ctx, cancel := context.WithTimeout(ctx, jwksTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, e.JWKSURL, nil)
	if err != nil {
		return jose.JSONWebKeySet{}, fmt.Errorf("appauth: jwks request: %w", err)
	}
	res, err := e.client.Do(req)
	if err != nil {
		return jose.JSONWebKeySet{}, fmt.Errorf("appauth: jwks fetch: %w", err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return jose.JSONWebKeySet{}, fmt.Errorf("appauth: jwks status %d", res.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, jwksMaxBytes+1))
	if err != nil {
		return jose.JSONWebKeySet{}, fmt.Errorf("appauth: jwks read: %w", err)
	}
	if len(body) > jwksMaxBytes {
		return jose.JSONWebKeySet{}, errors.New("appauth: jwks exceeds the size limit")
	}
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(body, &set); err != nil {
		return jose.JSONWebKeySet{}, fmt.Errorf("appauth: jwks decode: %w", err)
	}
	if len(set.Keys) == 0 {
		return jose.JSONWebKeySet{}, errors.New("appauth: jwks publishes no keys")
	}
	return set, nil
}
