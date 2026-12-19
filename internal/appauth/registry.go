// Package appauth verifies the objects App signs for a runtime deployment: the
// thread settings document, the message token, approval commands, control
// commands and watch tokens. This file holds the checks every one of them
// shares; later increments add each object's own claim rules.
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
	"crypto"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"gopkg.in/yaml.v3"

	"github.com/laenenai/agent-runtime/internal/telemetry"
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
	// operatorLogInterval is how often one operator warning or error may be
	// logged for the same issuer set.
	operatorLogInterval = time.Minute
)

// ErrRefused is returned for every object this package refuses. It never names
// which check failed.
var ErrRefused = errors.New("appauth: refused")

// ErrUnavailable is returned when the issuer registry cannot be reached. It
// wraps ErrRefused, so callers that treat every refusal alike keep working,
// and lets a caller return the contract's unavailable code instead.
var ErrUnavailable = fmt.Errorf("%w: registry unavailable", ErrRefused)

// ErrRemoved is returned when the issuer has no entry in the registry: an
// operator removed it. It wraps ErrRefused and is what a run step turns into
// the policy stop reason.
var ErrRemoved = fmt.Errorf("%w: issuer removed", ErrRefused)

// deploymentPattern is the configured deployment id's shape (contract §2.2).
var deploymentPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

// Capability names one app-provided capability (design §3). Every runtime-to-app
// call belongs to exactly one capability, and an absent capability is off.
type Capability string

// The capability names of the protocol (design §3).
const (
	CapContext     Capability = "context"
	CapSkills      Capability = "skills"
	CapMemory      Capability = "memory"
	CapLanding     Capability = "landing"
	CapSignals     Capability = "signals"
	CapConnections Capability = "connections"
	CapJobs        Capability = "jobs"
	CapFiles       Capability = "files"
	CapRestore     Capability = "restore"
)

// Endpoint is one capability's service base URL and the audience its runtime
// call tokens carry (design §3.2).
type Endpoint struct {
	URL      string `yaml:"endpoint" json:"endpoint"`
	Audience string `yaml:"audience" json:"audience"`
}

// Quotas bounds one issuer's load; a zero value means no quota is configured.
type Quotas struct {
	RunsPerMinute  int `yaml:"runs_per_minute" json:"runs_per_minute"`
	ConcurrentRuns int `yaml:"concurrent_runs" json:"concurrent_runs"`
}

// Issuer is one accepted App issuer. DeploymentID is the aud every object from
// this issuer must carry, and ClientCertSHA256 pins the certificate App presents
// for the RPCs that need caller authentication as defence in depth.
type Issuer struct {
	Iss string
	// Name is the required app name: the `app` telemetry label (T-1). It is
	// chosen by the operator, unique across entries and never id-shaped.
	Name string
	// LiteLLMKeyRef is the optional OpenBao reference to this app's model key,
	// confined to model-keys/<Name>.
	LiteLLMKeyRef    string
	JWKSURL          string
	DeploymentID     string
	ClientCertSHA256 string
	Dev              bool
	Quotas           Quotas
	SkillsDir        string
	DefaultTools     []string
	Capabilities     map[Capability]Endpoint
	// Generation is the entry's generation in the NATS KV registry. It is zero
	// for a registry loaded from an issuer file and increases whenever artctl
	// writes a changed entry.
	Generation uint64
}

// AppName returns the typed telemetry label for this issuer. It is the only
// way a loaded registry entry turns its name into an AppName.
func (i Issuer) AppName() telemetry.AppName {
	return telemetry.AppNameFromRegistry(i.Name)
}

// Has reports whether the issuer has the capability enabled. A capability is off
// by default, and a configured capability is only on when both its endpoint and
// audience are present.
func (i Issuer) Has(c Capability) bool {
	_, ok := i.Endpoint(c)
	return ok
}

// Endpoint returns the configured endpoint for c, or false when c is off.
func (i Issuer) Endpoint(c Capability) (Endpoint, bool) {
	if i.Capabilities == nil {
		return Endpoint{}, false
	}
	ep, ok := i.Capabilities[c]
	if !ok || ep.URL == "" || ep.Audience == "" {
		return Endpoint{}, false
	}
	return ep, true
}

// Registry holds the configured issuers and their cached key sets. It is safe
// for concurrent use.
type Registry struct {
	// mu guards issuers: a KV-backed registry's watcher replaces entries while
	// verifications and lookups read them.
	mu      sync.RWMutex
	issuers map[string]*issuerEntry
	// production is true when the registry was loaded with production checks.
	// It is immutable after load and closes the loopback no-certificate path.
	production bool
	// keyMu guards keyOwners, which records the issuer that first published each
	// key thumbprint. Two entries in one registry may not share a signing key.
	keyMu     sync.Mutex
	keyOwners map[string]string
	// logMu guards loggedAt, the per-issuer-set rate limiter for operator log
	// lines. logNow is nil in production and injectable by tests.
	logMu    sync.Mutex
	loggedAt map[string]time.Time
	logNow   func() time.Time
	// kv is nil for a registry loaded from an operator file; a KV-backed
	// registry reads the entry's generation authoritatively before each use.
	kv *kvBackend
}

// issuerEntry is one issuer's configuration plus the state of its JWKS cache.
type issuerEntry struct {
	Issuer
	registry *Registry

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
	Iss              string                  `yaml:"iss"`
	Name             string                  `yaml:"name"`
	LiteLLMKeyRef    string                  `yaml:"litellm_key_ref,omitempty"`
	JWKSURL          string                  `yaml:"jwks_url"`
	ClientCertSHA256 string                  `yaml:"client_cert_sha256"`
	Dev              bool                    `yaml:"dev"`
	Quotas           Quotas                  `yaml:"quotas"`
	SkillsDir        string                  `yaml:"skills_dir"`
	DefaultTools     []string                `yaml:"default_tools"`
	Capabilities     map[Capability]Endpoint `yaml:"capabilities"`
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
		// Unknown members are refused like every other invalid registry; the
		// YAML error names the member, never its value.
		return nil, fmt.Errorf("appauth: decode issuers: %w: %w", err, ErrRefused)
	}
	if err := cfg.validate(production); err != nil {
		return nil, err
	}

	r := &Registry{
		issuers:    make(map[string]*issuerEntry, len(cfg.Issuers)),
		keyOwners:  make(map[string]string),
		production: production,
	}
	for _, ic := range cfg.Issuers {
		r.issuers[ic.Iss] = newIssuerEntry(r, Issuer{
			Iss:              ic.Iss,
			Name:             ic.Name,
			LiteLLMKeyRef:    ic.LiteLLMKeyRef,
			JWKSURL:          ic.JWKSURL,
			DeploymentID:     cfg.DeploymentID,
			ClientCertSHA256: ic.ClientCertSHA256,
			Dev:              ic.Dev,
			Quotas:           ic.Quotas,
			SkillsDir:        ic.SkillsDir,
			DefaultTools:     append([]string(nil), ic.DefaultTools...),
			Capabilities:     cloneCapabilities(ic.Capabilities),
		})
	}
	return r, nil
}

// newIssuerEntry wraps one issuer's configuration in its JWKS cache.
func newIssuerEntry(r *Registry, iss Issuer) *issuerEntry {
	return &issuerEntry{
		registry: r,
		Issuer:   iss,
		client:   newJWKSClient(),
	}
}

// cloneCapabilities copies a capability map so the returned value never shares
// its map with configuration or a thread snapshot.
func cloneCapabilities(caps map[Capability]Endpoint) map[Capability]Endpoint {
	if len(caps) == 0 {
		return nil
	}
	out := make(map[Capability]Endpoint, len(caps))
	for c, ep := range caps {
		out[c] = ep
	}
	return out
}

// SnapshotCapabilities returns a copy of the issuer's enabled capabilities for
// storage in a thread record at CreateThread (design §9a). A capability that is
// absent or missing its endpoint or audience is not part of the snapshot.
func (i Issuer) SnapshotCapabilities() map[Capability]Endpoint {
	if i.Capabilities == nil {
		return nil
	}
	out := make(map[Capability]Endpoint, len(i.Capabilities))
	for c := range i.Capabilities {
		if ep, ok := i.Endpoint(c); ok {
			out[c] = ep
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// EffectiveCapabilities returns the capabilities active for a thread under both
// its snapshot and the current issuer entry (design §12.2). A capability whose
// endpoint or audience changed is suspended, and a capability removed from the
// current entry is removed; both are absent from the result, so the runtime
// makes no call with them.
func EffectiveCapabilities(snapshot map[Capability]Endpoint, current Issuer) map[Capability]Endpoint {
	if len(snapshot) == 0 {
		return nil
	}
	out := make(map[Capability]Endpoint, len(snapshot))
	for c := range snapshot {
		if ep, status := EffectiveCapability(snapshot, current, c); status == CapabilityActive {
			out[c] = ep
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// CapabilitiesAllowHold reports whether the effective capabilities permit
// approval holding: the app must provide both signals and landing (design §9a,
// §12.1). Without either, a held run could never announce its state or landing.
func CapabilitiesAllowHold(caps map[Capability]Endpoint) bool {
	_, signals := caps[CapSignals]
	_, landing := caps[CapLanding]
	return signals && landing
}

// EffectiveHoldSeconds returns the approval_hold_seconds a live thread uses. A
// thread whose effective capabilities lose signals or landing treats the hold as
// 0 (design §9a(1), §12.1); only a thread whose app has both keeps the stored
// value.
func EffectiveHoldSeconds(hold uint32, snapshot map[Capability]Endpoint, current Issuer) uint32 {
	if hold == 0 {
		return 0
	}
	if !CapabilitiesAllowHold(EffectiveCapabilities(snapshot, current)) {
		return 0
	}
	return hold
}

// Lookup returns the configuration for iss. It is safe on a nil Registry.
func (r *Registry) Lookup(iss string) (Issuer, bool) {
	if r == nil {
		return Issuer{}, false
	}
	r.mu.RLock()
	e, ok := r.issuers[iss]
	r.mu.RUnlock()
	if !ok {
		return Issuer{}, false
	}
	return e.Issuer, true
}

// IssuerByClientCert returns the issuer whose client-certificate pin matches
// certSHA256 (hex, colons allowed). A registry backed by NATS KV reads the
// current entries from the bucket first, so a removed or re-pinned issuer is
// never accepted from a stale cache. ErrUnavailable means the registry could not
// be read; every other error, including ErrRemoved, means no current issuer
// pins the certificate.
func (r *Registry) IssuerByClientCert(ctx context.Context, certSHA256 string) (Issuer, error) {
	cert := normalizedCert(certSHA256)
	if r == nil || cert == "" {
		return Issuer{}, ErrRemoved
	}
	if r.kv != nil {
		records, err := r.lookupKVRecords(ctx)
		if err != nil {
			return Issuer{}, err
		}
		for _, rec := range records {
			if normalizedCert(rec.ClientCertSHA256) == cert {
				return issuerFromRecord(rec), nil
			}
		}
		return Issuer{}, ErrRemoved
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, entry := range r.issuers {
		if normalizedCert(entry.ClientCertSHA256) == cert {
			return entry.Issuer, nil
		}
	}
	return Issuer{}, ErrRemoved
}

// HasUnpinnedIssuer reports whether the current registry has at least one issuer
// without a client-certificate pin (the loopback development case). A
// KV-backed registry reads the current entries from the bucket first;
// ErrUnavailable means the registry could not be read.
func (r *Registry) HasUnpinnedIssuer(ctx context.Context) (bool, error) {
	if r == nil {
		return false, nil
	}
	if r.kv != nil {
		records, err := r.lookupKVRecords(ctx)
		if err != nil {
			return false, err
		}
		if r.production || r.kv.production {
			return false, nil
		}
		for _, rec := range records {
			if normalizedCert(rec.ClientCertSHA256) == "" {
				return true, nil
			}
		}
		return false, nil
	}
	if r.production {
		return false, nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, entry := range r.issuers {
		if normalizedCert(entry.ClientCertSHA256) == "" {
			return true, nil
		}
	}
	return false, nil
}

// lookupKVRecords reads the current issuer records for a lookup, logs a
// rate-limited duplicate-pin warning, and validates the whole set. Any
// validation failure is counted and reported as an operator error before the
// lookup refuses.
func (r *Registry) lookupKVRecords(ctx context.Context) ([]issuerRecord, error) {
	records, err := readKVRecords(ctx, r.kv.js)
	if err != nil {
		if errors.Is(err, ErrRefused) {
			r.reportInvalidRegistry(ctx, err)
		}
		return nil, err
	}
	if issuers := duplicatePinIssuers(records); len(issuers) > 0 {
		r.warnDuplicatePins(issuers)
	}
	if len(records) == 0 {
		return nil, nil
	}
	if err := validateRecords(records, r.kv.production); err != nil {
		r.reportInvalidRegistry(ctx, err)
		telemetry.Metrics().RegistryInvalidRecords.Record(ctx, 1)
		return nil, err
	}
	telemetry.Metrics().RegistryInvalidRecords.Record(ctx, 0)
	return records, nil
}

// shouldLog reports whether an operator log line may be emitted now for key.
// The same key is limited to one line per minute.
func (r *Registry) shouldLog(key string) bool {
	if r == nil {
		return true
	}
	now := time.Now()
	if r.logNow != nil {
		now = r.logNow()
	}
	r.logMu.Lock()
	defer r.logMu.Unlock()
	if r.loggedAt == nil {
		r.loggedAt = make(map[string]time.Time)
	}
	if last, ok := r.loggedAt[key]; ok && now.Sub(last) < operatorLogInterval {
		return false
	}
	r.loggedAt[key] = now
	return true
}

// warnDuplicatePins emits the rate-limited duplicate-pin warning.
func (r *Registry) warnDuplicatePins(issuers []string) {
	key := "duplicate:" + strings.Join(uniqueSortedIssuers(issuers), "\x00")
	if !r.shouldLog(key) {
		return
	}
	slog.Warn("appauth: duplicate client certificate pins in issuer registry for " + issuerLogNames(issuers))
}

// reportInvalidRegistry counts one invalid KV record refusal and emits a
// rate-limited operator error naming the involved issuer ids, never a cert pin.
func (r *Registry) reportInvalidRegistry(ctx context.Context, err error) {
	telemetry.RecordRegistryInvalid(ctx)
	var issuers []string
	var validationErr *issuerValidationError
	if errors.As(err, &validationErr) {
		issuers = validationErr.issuers
	}
	key := "invalid:" + strings.Join(uniqueSortedIssuers(issuers), "\x00")
	if !r.shouldLog(key) {
		return
	}
	slog.Error("appauth: invalid issuer registry record for "+issuerLogNames(issuers),
		"err", err.Error())
}

// issuerValidationError carries the issuer ids an operator log may name while
// preserving the underlying ErrRefused error.
type issuerValidationError struct {
	issuers []string
	err     error
}

// Error returns the underlying refusal message.
func (e *issuerValidationError) Error() string { return e.err.Error() }

// Unwrap preserves errors.Is(err, ErrRefused) for callers.
func (e *issuerValidationError) Unwrap() error { return e.err }

// issuerRefusal wraps a refusal with the issuer ids it concerns.
func issuerRefusal(issuers []string, format string, args ...any) error {
	return &issuerValidationError{
		issuers: append([]string(nil), issuers...),
		err:     fmt.Errorf(format+": %w", append(args, ErrRefused)...),
	}
}

// uniqueSortedIssuers returns the sorted unique issuer ids; an empty id is
// kept as the empty string so distinct bad records keep distinct log keys.
func uniqueSortedIssuers(issuers []string) []string {
	seen := make(map[string]struct{}, len(issuers))
	out := make([]string, 0, len(issuers))
	for _, iss := range issuers {
		if _, ok := seen[iss]; ok {
			continue
		}
		seen[iss] = struct{}{}
		out = append(out, iss)
	}
	sort.Strings(out)
	return out
}

// issuerLogNames renders the issuer ids for an operator log line.
func issuerLogNames(issuers []string) string {
	if len(issuers) == 0 {
		return "<unknown>"
	}
	unique := uniqueSortedIssuers(issuers)
	out := make([]string, len(unique))
	for i, iss := range unique {
		if iss == "" {
			out[i] = "<empty>"
			continue
		}
		out[i] = iss
	}
	return strings.Join(out, ",")
}

// validateCertPins refuses two issuers whose client_cert_sha256 values collide
// after normalization (lowercase, colons stripped), so a certificate pin always
// identifies one issuer.
func validateCertPins(entries map[string]Issuer) error {
	keys := make([]string, 0, len(entries))
	for iss := range entries {
		keys = append(keys, iss)
	}
	sort.Strings(keys)
	seen := make(map[string]string, len(entries))
	for _, iss := range keys {
		cert := normalizedCert(entries[iss].ClientCertSHA256)
		if cert == "" {
			continue
		}
		if prev, dup := seen[cert]; dup {
			return fmt.Errorf("appauth: issuer %s: client_cert_sha256 is duplicated with %s: %w", iss, prev, ErrRefused)
		}
		seen[cert] = iss
	}
	return nil
}

// duplicatePinIssuers returns the sorted issuer ids whose normalized
// client-certificate pins collide, or nil when every pin is unique.
func duplicatePinIssuers(records []issuerRecord) []string {
	seen := make(map[string]string, len(records))
	duplicates := make(map[string]struct{})
	for _, rec := range records {
		cert := normalizedCert(rec.ClientCertSHA256)
		if cert == "" {
			continue
		}
		if previous, dup := seen[cert]; dup {
			duplicates[previous] = struct{}{}
			duplicates[rec.Iss] = struct{}{}
			continue
		}
		seen[cert] = rec.Iss
	}
	if len(duplicates) == 0 {
		return nil
	}
	out := make([]string, 0, len(duplicates))
	for iss := range duplicates {
		out = append(out, iss)
	}
	sort.Strings(out)
	return out
}

// validate refuses a registry the runtime cannot safely run with. Configuration
// errors are operator-facing, but they still wrap ErrRefused so a caller that
// treats every refusal alike keeps working.
func (c issuersConfig) validate(production bool) error {
	if !deploymentPattern.MatchString(c.DeploymentID) {
		return issuerRefusal(firstIssuerIDs(c.Issuers), "appauth: deployment_id is invalid")
	}
	if len(c.Issuers) == 0 {
		return issuerRefusal(nil, "appauth: no issuers configured")
	}
	seenIss := make(map[string]struct{}, len(c.Issuers))
	seenNames := make(map[string]string, len(c.Issuers))
	seenJWKS := make(map[string]string, len(c.Issuers))
	seenCert := make(map[string]string, len(c.Issuers))
	seenAudience := make(map[string]string)
	seenOrigin := make(map[string]string)
	for i, ic := range c.Issuers {
		if ic.Iss == "" {
			return issuerRefusal([]string{ic.Iss}, "appauth: issuers[%d]: iss is empty", i)
		}
		if _, dup := seenIss[ic.Iss]; dup {
			return issuerRefusal([]string{ic.Iss}, "appauth: issuers[%d]: iss is duplicated", i)
		}
		seenIss[ic.Iss] = struct{}{}
		if err := validateIssuerName(ic, i, seenNames); err != nil {
			return err
		}
		if err := validateLiteLLMKeyRef(ic, i); err != nil {
			return err
		}
		issOrigin, ok := urlOrigin(ic.Iss)
		if !ok {
			return issuerRefusal([]string{ic.Iss}, "appauth: issuers[%d]: iss must be an http or https URL", i)
		}

		if !validJWKSURL(ic.JWKSURL) {
			return issuerRefusal([]string{ic.Iss}, "appauth: issuers[%d]: jwks_url must be https, or http to a loopback host", i)
		}
		jwksKey := canonicalURLKey(ic.JWKSURL)
		if prev, dup := seenJWKS[jwksKey]; dup {
			return issuerRefusal([]string{ic.Iss, prev}, "appauth: issuers[%d]: jwks_url is duplicated with %s", i, prev)
		}
		seenJWKS[jwksKey] = ic.Iss

		if cert := normalizedCert(ic.ClientCertSHA256); cert != "" {
			if prev, dup := seenCert[cert]; dup {
				return issuerRefusal([]string{ic.Iss, prev}, "appauth: issuer %s: client_cert_sha256 is duplicated with %s", ic.Iss, prev)
			}
			seenCert[cert] = ic.Iss
		}

		if ic.Quotas.RunsPerMinute < 0 || ic.Quotas.ConcurrentRuns < 0 {
			return issuerRefusal([]string{ic.Iss}, "appauth: issuers[%d]: quotas must not be negative", i)
		}

		if production {
			if ic.Dev {
				return issuerRefusal([]string{ic.Iss}, "appauth: issuers[%d]: dev issuer in production", i)
			}
			if ic.ClientCertSHA256 == "" {
				return issuerRefusal([]string{ic.Iss}, "appauth: issuers[%d]: production requires client_cert_sha256", i)
			}
		}

		// Each capability's audience is unique across entries, and no audience may
		// be shared by a runtime-act capability and a skill- or tool-act one.
		actClasses := make(map[string]map[string]bool)
		for cap, ep := range ic.Capabilities {
			if !knownCapability(cap) {
				return issuerRefusal([]string{ic.Iss}, "appauth: issuers[%d]: unknown capability %q", i, cap)
			}
			if ep.URL == "" || ep.Audience == "" {
				return issuerRefusal([]string{ic.Iss}, "appauth: issuers[%d]: capability %q needs an endpoint and audience", i, cap)
			}
			if !validEndpointURL(ep.URL) {
				return issuerRefusal([]string{ic.Iss}, "appauth: issuers[%d]: capability %q endpoint must be https, or http to a loopback host", i, cap)
			}
			epOrigin, ok := urlOrigin(ep.URL)
			if !ok {
				return issuerRefusal([]string{ic.Iss}, "appauth: issuers[%d]: capability %q endpoint is not a URL", i, cap)
			}
			// A dev entry may point a capability at another loopback origin; a
			// production registry refuses that override because it refuses dev
			// entries outright.
			if epOrigin != issOrigin && (!ic.Dev || production) {
				return issuerRefusal([]string{ic.Iss}, "appauth: issuers[%d]: capability %q endpoint origin must match iss", i, cap)
			}
			if prev, dup := seenAudience[ep.Audience]; dup && prev != ic.Iss {
				return issuerRefusal([]string{ic.Iss, prev}, "appauth: issuers[%d]: capability %q audience is duplicated with %s", i, cap, prev)
			}
			seenAudience[ep.Audience] = ic.Iss
			if prev, dup := seenOrigin[epOrigin]; dup && prev != ic.Iss {
				return issuerRefusal([]string{ic.Iss, prev}, "appauth: issuers[%d]: capability %q endpoint origin is duplicated with %s", i, cap, prev)
			}
			seenOrigin[epOrigin] = ic.Iss

			kinds := capabilityActKinds(cap)
			if actClasses[ep.Audience] == nil {
				actClasses[ep.Audience] = make(map[string]bool, len(kinds))
			}
			for kind := range kinds {
				actClasses[ep.Audience][kind] = true
			}
		}
		for _, kinds := range actClasses {
			if kinds["runtime"] && (kinds["skill"] || kinds["tool"]) {
				return issuerRefusal([]string{ic.Iss}, "appauth: issuers[%d]: an audience is shared by runtime-act and skill/tool-act capabilities", i)
			}
		}
	}
	return nil
}

// validateIssuerName checks the required name: the contract pattern, not
// id-shaped, and unique across entries.
func validateIssuerName(ic issuerConfig, index int, seen map[string]string) error {
	if ic.Name == "" {
		return issuerRefusal([]string{ic.Iss}, "appauth: issuers[%d]: name is required", index)
	}
	if !telemetry.ValidAppName(ic.Name) {
		return issuerRefusal([]string{ic.Iss}, "appauth: issuers[%d]: name is malformed", index)
	}
	if telemetry.IsReservedAppName(ic.Name) {
		// legacy labels the legacy run-token path (until R3 Task 12) and
		// unknown a refusal whose app cannot be known.
		return issuerRefusal([]string{ic.Iss}, "appauth: issuers[%d]: name is reserved", index)
	}
	if prev, dup := seen[ic.Name]; dup {
		return issuerRefusal([]string{ic.Iss, prev}, "appauth: issuers[%d]: name is duplicated with %s", index, prev)
	}
	seen[ic.Name] = ic.Iss
	return nil
}

// validateLiteLLMKeyRef confines an optional model-key reference to exactly
// model-keys/<the entry's own name> (one segment, fixed prefix).
func validateLiteLLMKeyRef(ic issuerConfig, index int) error {
	if ic.LiteLLMKeyRef == "" {
		return nil
	}
	if ic.LiteLLMKeyRef != "model-keys/"+ic.Name {
		return issuerRefusal([]string{ic.Iss}, "appauth: issuers[%d]: litellm_key_ref is invalid", index)
	}
	return nil
}

// firstIssuerIDs returns the first issuer id for a registry-wide error.
func firstIssuerIDs(issuers []issuerConfig) []string {
	if len(issuers) == 0 {
		return nil
	}
	return []string{issuers[0].Iss}
}

// knownCapability reports whether c is one of the protocol's capabilities.
func knownCapability(c Capability) bool {
	switch c {
	case CapContext, CapSkills, CapMemory, CapLanding, CapSignals,
		CapConnections, CapJobs, CapFiles, CapRestore:
		return true
	default:
		return false
	}
}

// capabilityActKinds returns the act kinds the capability's calls use. The
// §12.5 rule forbids one audience being shared between a runtime-act capability
// and a skill- or tool-act one.
func capabilityActKinds(c Capability) map[string]bool {
	switch c {
	case CapMemory, CapConnections:
		return map[string]bool{"skill": true, "tool": true}
	default:
		return map[string]bool{"runtime": true}
	}
}

// validEndpointURL requires https, or plain http only to a loopback host, the
// same rule the App client enforces for a capability endpoint.
func validEndpointURL(raw string) bool {
	return validJWKSURL(raw)
}

// urlOrigin returns the canonical scheme://host:port origin of raw.
func urlOrigin(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", false
	}
	port := u.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return scheme + "://" + net.JoinHostPort(host, port), true
}

// canonicalURLKey normalizes a JWKS URL for duplicate comparison.
func canonicalURLKey(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return raw
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	return strings.TrimRight(u.String(), "/")
}

// normalizedCert normalizes a client-certificate SHA-256 pin for duplicate
// comparison.
func normalizedCert(raw string) string {
	return strings.ToLower(strings.ReplaceAll(strings.TrimSpace(raw), ":", ""))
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
	if e.registry != nil {
		if err := e.registry.claimKeyThumbprints(e.Iss, set); err != nil {
			return jose.JSONWebKeySet{}, err
		}
	}
	return set, nil
}

// claimKeyThumbprints records every key's SHA-256 thumbprint against iss and
// refuses a key another issuer entry already published. The check runs when keys
// are fetched because the thumbprint is not part of the registry file.
func (r *Registry) claimKeyThumbprints(iss string, set jose.JSONWebKeySet) error {
	for _, key := range set.Keys {
		thumb, err := key.Thumbprint(crypto.SHA256)
		if err != nil {
			return fmt.Errorf("appauth: jwks key thumbprint: %w", err)
		}
		id := hex.EncodeToString(thumb)
		r.keyMu.Lock()
		owner, seen := r.keyOwners[id]
		if seen && owner != iss {
			r.keyMu.Unlock()
			return fmt.Errorf("appauth: issuer %s publishes a key thumbprint from %s: %w", iss, owner, ErrRefused)
		}
		r.keyOwners[id] = iss
		r.keyMu.Unlock()
	}
	return nil
}
