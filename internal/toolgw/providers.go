package toolgw

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"gopkg.in/yaml.v3"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/telemetry"
)

// KVProviders is the NATS KV bucket that holds one record per tool provider.
const KVProviders = natsx.KVToolProviders

// LocalApp is the grant name for runs that belong to no app (the runtime's own
// CLI and dev runs).
const LocalApp = "local"

// AuthMode says what credential toolgw presents upstream.
type AuthMode string

// The auth modes of design §4.2. The modes are schema-level here; their
// secret handling arrives in T3b.
const (
	AuthNone                   AuthMode = "none"
	AuthRuntimeToken           AuthMode = "runtime_token"
	AuthBearer                 AuthMode = "bearer"
	AuthMTLS                   AuthMode = "mtls"
	AuthOAuthClientCredentials AuthMode = "oauth_client_credentials" //nolint:gosec // auth mode name, not a credential
	AuthPerson                 AuthMode = "person"
	AuthWebSession             AuthMode = "web_session"
)

// Auth is a provider's upstream credential configuration. The secret itself
// never appears in the record: only a reference to where it is read from.
type Auth struct {
	Mode            AuthMode `yaml:"mode" json:"mode"`
	TokenRef        string   `yaml:"token_ref,omitempty" json:"token_ref,omitempty"`
	ClientCertRef   string   `yaml:"client_cert_ref,omitempty" json:"client_cert_ref,omitempty"`
	ClientKeyRef    string   `yaml:"client_key_ref,omitempty" json:"client_key_ref,omitempty"`
	CARef           string   `yaml:"ca_ref,omitempty" json:"ca_ref,omitempty"`
	TokenURL        string   `yaml:"token_url,omitempty" json:"token_url,omitempty"`
	ClientID        string   `yaml:"client_id,omitempty" json:"client_id,omitempty"`
	ClientSecretRef string   `yaml:"client_secret_ref,omitempty" json:"client_secret_ref,omitempty"`
	Scopes          []string `yaml:"scopes,omitempty" json:"scopes,omitempty"`
}

// RateLimit is a per-node token bucket, per provider or per app × provider.
type RateLimit struct {
	PerSecond float64 `yaml:"per_second" json:"per_second"`
	Burst     int     `yaml:"burst" json:"burst"`
}

// Risk is a tool's risk class.
type Risk string

// The risk classes.
const (
	RiskRead        Risk = "read"
	RiskWrite       Risk = "write"
	RiskDestructive Risk = "destructive"
)

// Approval is the acknowledgement a call needs.
type Approval string

// The approval levels.
const (
	ApprovalNone   Approval = "none"
	ApprovalSingle Approval = "single"
	ApprovalDouble Approval = "double"
)

// ToolPolicy is the operator's classification of one upstream tool. It overrides
// whatever annotations the server declares.
type ToolPolicy struct {
	Risk     Risk     `yaml:"risk" json:"risk"`
	Approval Approval `yaml:"approval" json:"approval"`
}

// Grant lets one app (a registry name, or "local") use the provider for some
// tenants ("*" for all).
type Grant struct {
	App     string   `yaml:"app" json:"app"`
	Tenants []string `yaml:"tenants" json:"tenants"`
}

// Duration is a time.Duration that JSON spells as "10s".
type Duration time.Duration

// MarshalJSON encodes d as a duration string.
func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(time.Duration(d).String()) }

// UnmarshalJSON decodes a duration string.
func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

// UnmarshalYAML decodes a duration string.
func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	var s string
	if err := n.Decode(&s); err != nil {
		return err
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

// Provider is one configured MCP server. In the NATS KV bucket it is the
// record stored under the provider's key: Generation increases whenever artctl
// writes a changed record.
type Provider struct {
	Name             string                `yaml:"name" json:"name"`
	Endpoint         string                `yaml:"endpoint" json:"endpoint"`
	Auth             Auth                  `yaml:"auth" json:"auth"`
	Allow            []string              `yaml:"allow,omitempty" json:"allow,omitempty"`
	Deny             []string              `yaml:"deny,omitempty" json:"deny,omitempty"`
	Tools            map[string]ToolPolicy `yaml:"tools,omitempty" json:"tools,omitempty"`
	DefaultPolicy    *ToolPolicy           `yaml:"default_policy,omitempty" json:"default_policy,omitempty"`
	Timeout          Duration              `yaml:"timeout,omitempty" json:"timeout,omitempty"`
	MaxResponseBytes int64                 `yaml:"max_response_bytes,omitempty" json:"max_response_bytes,omitempty"`
	RateLimit        *RateLimit            `yaml:"rate_limit,omitempty" json:"rate_limit,omitempty"`
	PerAppRateLimit  *RateLimit            `yaml:"per_app_rate_limit,omitempty" json:"per_app_rate_limit,omitempty"`
	Grants           []Grant               `yaml:"grants,omitempty" json:"grants,omitempty"`
	Dev              bool                  `yaml:"dev,omitempty" json:"dev,omitempty"`
	Generation       uint64                `yaml:"-" json:"generation,omitempty"`
}

const (
	// ProvidersSchemaVersion is the only tool-providers file schema version.
	ProvidersSchemaVersion  = 1
	defaultTimeout          = 30 * time.Second
	maxTimeout              = 120 * time.Second
	defaultMaxResponseBytes = 256 << 10
	maxMaxResponseBytes     = 8 << 20
)

// timeout returns the effective per-call timeout.
func (p Provider) timeout() time.Duration {
	if p.Timeout <= 0 {
		return defaultTimeout
	}
	return time.Duration(p.Timeout)
}

// responseCap returns the effective response-size cap.
func (p Provider) responseCap() int64 {
	if p.MaxResponseBytes <= 0 {
		return defaultMaxResponseBytes
	}
	return p.MaxResponseBytes
}

// exposes reports whether an upstream tool passes the allow and deny lists.
func (p Provider) exposes(tool string) bool {
	for _, d := range p.Deny {
		if d == tool {
			return false
		}
	}
	if len(p.Allow) == 0 {
		return true
	}
	for _, a := range p.Allow {
		if a == tool {
			return true
		}
	}
	return false
}

// policy returns the tool's classification: its own entry, the provider's
// default, or write with single approval.
func (p Provider) policy(tool string) ToolPolicy {
	if tp, ok := p.Tools[tool]; ok {
		return tp
	}
	if p.DefaultPolicy != nil {
		return *p.DefaultPolicy
	}
	return ToolPolicy{Risk: RiskWrite, Approval: ApprovalSingle}
}

// granted reports whether app may use the provider for tenant. An empty tenant
// matches only a "*" grant.
func (p Provider) granted(app, tenant string) bool {
	for _, g := range p.Grants {
		if g.App != app {
			continue
		}
		for _, t := range g.Tenants {
			if t == "*" || (tenant != "" && t == tenant) {
				return true
			}
		}
	}
	return false
}

// annotations renders the operator's classification as MCP hints, which the
// runtime turns into its approval levels.
func annotations(tp ToolPolicy) *mcp.ToolAnnotations {
	yes := true
	switch {
	case tp.Approval == ApprovalNone:
		return &mcp.ToolAnnotations{ReadOnlyHint: true}
	case tp.Approval == ApprovalDouble || tp.Risk == RiskDestructive:
		return &mcp.ToolAnnotations{DestructiveHint: &yes}
	default:
		no := false
		return &mcp.ToolAnnotations{DestructiveHint: &no}
	}
}

var (
	secretSegmentPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	secretFieldPattern   = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	tenantIDPattern      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
)

// providersFile is the YAML document's shape (design §4.2). version is
// required and must be ProvidersSchemaVersion.
type providersFile struct {
	Version   int        `yaml:"version"`
	Providers []Provider `yaml:"providers"`
}

// LoadProvidersFile reads and strictly validates a tool-providers file.
func LoadProvidersFile(path string, production bool) ([]Provider, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- the operator names this configuration file.
	if err != nil {
		return nil, fmt.Errorf("toolgw: read providers: %w", err)
	}
	return ParseProviders(data, production)
}

// ParseProviders decodes and strictly validates a tool-providers document:
// unknown fields, a missing or unknown version, invalid or reserved names,
// malformed endpoints or secret references, inconsistent policies, out-of-range
// limits and empty grants are refused. Production also refuses dev: true.
func ParseProviders(data []byte, production bool) ([]Provider, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var f providersFile
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("toolgw: decode providers: %w", err)
	}
	var extra any
	switch err := dec.Decode(&extra); {
	case errors.Is(err, io.EOF):
	case err != nil:
		return nil, fmt.Errorf("toolgw: decode providers: %w", err)
	default:
		return nil, errors.New("toolgw: providers file must contain one document")
	}
	if f.Version != ProvidersSchemaVersion {
		return nil, fmt.Errorf("toolgw: providers file version %d is not supported (want %d)", f.Version, ProvidersSchemaVersion)
	}
	if err := validateProviders(f.Providers, production); err != nil {
		return nil, err
	}
	return f.Providers, nil
}

// ValidateProviders re-checks providers built in memory before they are
// written to the KV bucket, so a record built without ParseProviders cannot
// bypass the schema rules.
func ValidateProviders(ps []Provider, production bool) error {
	return validateProviders(ps, production)
}

func validateProviders(ps []Provider, production bool) error {
	seen := make(map[string]bool, len(ps))
	for i, p := range ps {
		if err := validateProvider(p, production); err != nil {
			return fmt.Errorf("toolgw: providers[%d]: %w", i, err)
		}
		if seen[p.Name] {
			return fmt.Errorf("toolgw: providers[%d]: name %q is duplicated", i, p.Name)
		}
		seen[p.Name] = true
	}
	return nil
}

func validateProvider(p Provider, production bool) error {
	if !providerNamePattern.MatchString(p.Name) {
		return fmt.Errorf("name %q must match %s", p.Name, providerNamePattern)
	}
	if !natsx.ValidID(p.Name) {
		return fmt.Errorf("name %q is not a valid NATS key", p.Name)
	}
	if reservedProviders[p.Name] {
		return fmt.Errorf("name %q is reserved", p.Name)
	}
	if p.Dev && production {
		return errors.New("dev: true is refused in production")
	}
	if err := validateURL("endpoint", p.Endpoint, p.Dev); err != nil {
		return err
	}
	if err := validateAuth(p.Auth, p.Dev); err != nil {
		return fmt.Errorf("auth: %w", err)
	}
	for _, list := range [][]string{p.Allow, p.Deny} {
		for _, name := range list {
			if !toolNamePattern.MatchString(name) {
				return fmt.Errorf("tool name %q is invalid", name)
			}
		}
	}
	for name, tp := range p.Tools {
		if !toolNamePattern.MatchString(name) {
			return fmt.Errorf("tool name %q is invalid", name)
		}
		if err := validatePolicy(tp); err != nil {
			return fmt.Errorf("tools.%s: %w", name, err)
		}
	}
	if p.DefaultPolicy != nil {
		if err := validatePolicy(*p.DefaultPolicy); err != nil {
			return fmt.Errorf("default_policy: %w", err)
		}
	}
	if p.Timeout < 0 || time.Duration(p.Timeout) > maxTimeout {
		return fmt.Errorf("timeout must be between 0 and %s", maxTimeout)
	}
	if p.MaxResponseBytes < 0 || p.MaxResponseBytes > maxMaxResponseBytes {
		return fmt.Errorf("max_response_bytes must be between 0 and %d", maxMaxResponseBytes)
	}
	if err := validateRateLimit("rate_limit", p.RateLimit); err != nil {
		return err
	}
	if err := validateRateLimit("per_app_rate_limit", p.PerAppRateLimit); err != nil {
		return err
	}
	for _, g := range p.Grants {
		if !validGrantApp(g.App) {
			return errors.New("a grant must name an app registry name or local")
		}
		if len(g.Tenants) == 0 {
			return errors.New("a grant needs at least one tenant (or \"*\")")
		}
		for _, t := range g.Tenants {
			if t != "*" && !tenantIDPattern.MatchString(t) {
				return errors.New("a grant tenant must be \"*\" or a tenant id")
			}
		}
	}
	return nil
}

func validateRateLimit(name string, rl *RateLimit) error {
	if rl == nil {
		return nil
	}
	if rl.PerSecond <= 0 || rl.Burst < 1 {
		return fmt.Errorf("%s needs per_second > 0 and burst >= 1", name)
	}
	return nil
}

func validatePolicy(tp ToolPolicy) error {
	switch tp.Risk {
	case RiskRead:
		switch tp.Approval {
		case ApprovalNone, ApprovalSingle, ApprovalDouble:
			return nil
		default:
			return fmt.Errorf("approval %q is unknown", tp.Approval)
		}
	case RiskWrite:
		if tp.Approval != ApprovalSingle && tp.Approval != ApprovalDouble {
			return errors.New("a write needs approval single or double")
		}
	case RiskDestructive:
		if tp.Approval != ApprovalDouble {
			return errors.New("a destructive tool needs approval double")
		}
	default:
		return fmt.Errorf("risk %q is unknown (read, write, destructive)", tp.Risk)
	}
	return nil
}

func validateURL(field, raw string, dev bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.RawFragment != "" || u.Fragment != "" {
		return fmt.Errorf("%s must be an absolute URL without userinfo, query or fragment", field)
	}
	switch {
	case u.Scheme == "https":
		return nil
	case u.Scheme == "http" && dev:
		return nil
	default:
		return fmt.Errorf("%s must be https (plain http only with dev: true)", field)
	}
}

func validateAuth(a Auth, dev bool) error {
	switch a.Mode {
	case AuthNone, AuthRuntimeToken, AuthPerson:
	case AuthBearer:
		if !validSecretRef(a.TokenRef) {
			return errors.New("token_ref must be toolgw/providers/<name>#<field>")
		}
	case AuthMTLS:
		if !validSecretRef(a.ClientCertRef) {
			return errors.New("client_cert_ref must be toolgw/providers/<name>#<field>")
		}
		if !validSecretRef(a.ClientKeyRef) {
			return errors.New("client_key_ref must be toolgw/providers/<name>#<field>")
		}
		if a.CARef != "" && !validSecretRef(a.CARef) {
			return errors.New("ca_ref must be toolgw/providers/<name>#<field>")
		}
	case AuthOAuthClientCredentials:
		if err := validateURL("token_url", a.TokenURL, dev); err != nil {
			return err
		}
		if a.ClientID == "" {
			return errors.New("client_id is required")
		}
		if a.ClientSecretRef == "" && a.ClientKeyRef == "" {
			return errors.New("oauth_client_credentials needs client_secret_ref or client_key_ref")
		}
		if a.ClientSecretRef != "" && !validSecretRef(a.ClientSecretRef) {
			return errors.New("client_secret_ref must be toolgw/providers/<name>#<field>")
		}
		if a.ClientKeyRef != "" && !validSecretRef(a.ClientKeyRef) {
			return errors.New("client_key_ref must be toolgw/providers/<name>#<field>")
		}
		for _, scope := range a.Scopes {
			if scope == "" || strings.ContainsAny(scope, " \t\r\n") {
				return errors.New("scopes must be non-empty tokens without whitespace")
			}
		}
	case AuthWebSession:
		return errors.New("web_session is reserved and not implemented")
	default:
		return fmt.Errorf("mode %q is unknown", a.Mode)
	}
	if a.TokenRef != "" && a.Mode != AuthBearer {
		return errors.New("token_ref is only valid for bearer mode")
	}
	if a.ClientCertRef != "" && a.Mode != AuthMTLS {
		return errors.New("client_cert_ref is only valid for mtls mode")
	}
	if a.ClientKeyRef != "" && a.Mode != AuthMTLS && a.Mode != AuthOAuthClientCredentials {
		return errors.New("client_key_ref is only valid for mtls or oauth_client_credentials mode")
	}
	if a.CARef != "" && a.Mode != AuthMTLS {
		return errors.New("ca_ref is only valid for mtls mode")
	}
	if a.TokenURL != "" && a.Mode != AuthOAuthClientCredentials {
		return errors.New("token_url is only valid for oauth_client_credentials mode")
	}
	if a.ClientID != "" && a.Mode != AuthOAuthClientCredentials {
		return errors.New("client_id is only valid for oauth_client_credentials mode")
	}
	if a.ClientSecretRef != "" && a.Mode != AuthOAuthClientCredentials {
		return errors.New("client_secret_ref is only valid for oauth_client_credentials mode")
	}
	if len(a.Scopes) > 0 && a.Mode != AuthOAuthClientCredentials {
		return errors.New("scopes are only valid for oauth_client_credentials mode")
	}
	return nil
}

func validSecretRef(ref string) bool {
	path, field, ok := strings.Cut(ref, "#")
	if !ok || field == "" || strings.Contains(field, "#") {
		return false
	}
	if !strings.HasPrefix(path, "toolgw/providers/") {
		return false
	}
	rest := strings.TrimPrefix(path, "toolgw/providers/")
	if rest == "" {
		return false
	}
	for _, seg := range strings.Split(rest, "/") {
		if seg == "." || seg == ".." || !secretSegmentPattern.MatchString(seg) {
			return false
		}
	}
	return secretFieldPattern.MatchString(field)
}

func validGrantApp(app string) bool {
	if app == LocalApp {
		return true
	}
	return telemetry.ValidAppName(app) && !telemetry.IsReservedAppName(app)
}

// ValidateGrants checks every grant against the current issuer registry names.
// "local" is always allowed and knownApps may be nil when no registry entries
// exist.
func ValidateGrants(ps []Provider, knownApps map[string]bool) error {
	for i, p := range ps {
		for _, g := range p.Grants {
			if g.App == LocalApp {
				continue
			}
			if !knownApps[g.App] {
				return fmt.Errorf("toolgw: providers[%d]: grant app %q is not in the issuer registry", i, g.App)
			}
		}
	}
	return nil
}

// EncodeProviderRecord encodes one provider as the KV record stored under its
// name. The record carries the generation.
func EncodeProviderRecord(p Provider) ([]byte, error) {
	if err := validateProvider(p, false); err != nil {
		return nil, fmt.Errorf("toolgw: encode provider %q: %w", p.Name, err)
	}
	data, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("toolgw: encode provider %q: %w", p.Name, err)
	}
	return data, nil
}

// decodeProviderRecord strictly decodes the record's JSON shape. The watcher
// uses this and leaves per-mode credential checks to the call path, so a
// record written by a test or an older writer still fails closed at use rather
// than changing what the watcher exposes.
func decodeProviderRecord(data []byte) (Provider, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var p Provider
	if err := dec.Decode(&p); err != nil {
		return Provider{}, fmt.Errorf("toolgw: decode provider record: %w", err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return Provider{}, errors.New("toolgw: invalid provider record")
	}
	return p, nil
}

// DecodeProviderRecord strictly decodes and validates one KV provider record.
func DecodeProviderRecord(data []byte) (Provider, error) {
	return decodeProviderRecordFor(data, false)
}

func decodeProviderRecordFor(data []byte, production bool) (Provider, error) {
	p, err := decodeProviderRecord(data)
	if err != nil {
		return Provider{}, err
	}
	if err := validateProvider(p, production); err != nil {
		return Provider{}, fmt.Errorf("toolgw: invalid provider record: %w", err)
	}
	return p, nil
}

// EnsureProvidersBucket creates the providers bucket if it is missing. The
// toolgw process itself never calls this: only the operator does.
func EnsureProvidersBucket(ctx context.Context, js jetstream.JetStream) error {
	_, err := js.CreateOrUpdateKeyValue(ctx, jetstream.KeyValueConfig{
		Bucket:  KVProviders,
		History: 5,
		Storage: jetstream.FileStorage,
	})
	if err != nil {
		return fmt.Errorf("toolgw: ensure kv %s: %w", KVProviders, err)
	}
	return nil
}

const (
	providersReconnectWait = 100 * time.Millisecond
	providersAPITimeout    = 5 * time.Second
)

// ProviderSet is a live view of the providers bucket. Every node watches the
// bucket, so an apply reaches all of them within the watch latency.
type ProviderSet struct {
	js         jetstream.JetStream
	production bool

	mu         sync.RWMutex
	providers  map[string]Provider
	staleSince time.Time

	readyOnce sync.Once
	ready     chan struct{}
	changed   func(string)
}

// WatchProviders starts a watcher on the providers bucket. changed is called
// after each applied change. Every record is validated with the same rules the
// apply path uses, and an optional production argument applies the dev: true
// rule on read; an invalid record is dropped and counted (fail closed: its
// tools disappear) without its contents or secret references entering a log or
// metric. It waits for the first complete snapshot.
func WatchProviders(ctx context.Context, js jetstream.JetStream, changed func(name string), production ...bool) (*ProviderSet, error) {
	if js == nil {
		return nil, errors.New("toolgw: nil JetStream")
	}
	prod := false
	if len(production) > 0 {
		prod = production[0]
	}
	opCtx, cancel := context.WithTimeout(ctx, providersAPITimeout)
	defer cancel()
	if _, err := js.KeyValue(opCtx, KVProviders); err != nil {
		return nil, fmt.Errorf("toolgw: open kv %s: %w", KVProviders, err)
	}
	s := &ProviderSet{
		js:         js,
		production: prod,
		providers:  make(map[string]Provider),
		ready:      make(chan struct{}),
		changed:    changed,
	}
	go s.run(ctx)
	select {
	case <-s.ready:
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(10 * time.Second):
		return nil, errors.New("toolgw: providers watch did not load")
	}
	return s, nil
}

func (s *ProviderSet) run(ctx context.Context) {
	nc := natsx.ConnForBucket(s.js, KVProviders)
	var statusCh chan nats.Status
	if nc != nil {
		statusCh = nc.StatusChanged(nats.CONNECTED, nats.RECONNECTING, nats.DISCONNECTED, nats.CLOSED)
		defer nc.RemoveStatusListener(statusCh)
	}
	for {
		if ctx.Err() != nil {
			return
		}
		if nc != nil && !nc.IsConnected() {
			s.markStale()
			if !providerSleep(ctx, providersReconnectWait) {
				return
			}
			continue
		}
		reqCtx, cancel := context.WithTimeout(ctx, providersAPITimeout)
		kv, err := s.js.KeyValue(reqCtx, KVProviders)
		cancel()
		if err != nil {
			s.markStale()
			if !providerSleep(ctx, providersReconnectWait) {
				return
			}
			continue
		}
		watchCtx, stopWatch := context.WithCancel(ctx)
		kw, err := kv.WatchAll(watchCtx)
		if err != nil {
			stopWatch()
			s.markStale()
			if !providerSleep(ctx, providersReconnectWait) {
				return
			}
			continue
		}
		s.markLive()
		s.consume(watchCtx, kw, statusCh)
		_ = kw.Stop()
		stopWatch()
	}
}

func (s *ProviderSet) consume(ctx context.Context, kw jetstream.KeyWatcher, statusCh <-chan nats.Status) {
	fresh := make(map[string]Provider)
	loading := true
	for {
		select {
		case <-ctx.Done():
			return
		case status, ok := <-statusCh:
			if !ok {
				statusCh = nil
				continue
			}
			switch status {
			case nats.CONNECTED:
				s.markLive()
				return
			default:
				s.markStale()
			}
		case entry, ok := <-kw.Updates():
			if !ok {
				s.markStale()
				return
			}
			if entry == nil {
				s.mu.Lock()
				s.providers = fresh
				s.mu.Unlock()
				loading = false
				s.readyOnce.Do(func() { close(s.ready) })
				continue
			}
			name := entry.Key()
			if entry.Operation() != jetstream.KeyValuePut {
				if loading {
					delete(fresh, name)
				} else {
					s.mu.Lock()
					delete(s.providers, name)
					s.mu.Unlock()
				}
				if s.changed != nil {
					s.changed(name)
				}
				continue
			}
			p, err := decodeProviderRecordFor(entry.Value(), s.production)
			if err != nil || p.Name != name || p.Name == "" {
				telemetry.RecordProviderInvalid(ctx)
				if loading {
					delete(fresh, name)
				} else {
					s.mu.Lock()
					delete(s.providers, name)
					s.mu.Unlock()
				}
				if s.changed != nil {
					s.changed(name)
				}
				continue
			}
			if loading {
				fresh[name] = p
			} else {
				s.mu.Lock()
				s.providers[name] = p
				s.mu.Unlock()
				if s.changed != nil {
					s.changed(name)
				}
			}
		}
	}
}

func (s *ProviderSet) markStale() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.staleSince.IsZero() {
		s.staleSince = time.Now()
	}
}

func (s *ProviderSet) markLive() {
	s.mu.Lock()
	s.staleSince = time.Time{}
	s.mu.Unlock()
}

// Ready is closed once the initial providers snapshot has loaded.
func (s *ProviderSet) Ready() <-chan struct{} {
	if s == nil {
		ch := make(chan struct{})
		close(ch)
		return ch
	}
	return s.ready
}

// StaleSeconds is zero while the watch is connected, and the time since the
// disconnect otherwise.
func (s *ProviderSet) StaleSeconds() float64 {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.staleSince.IsZero() {
		return 0
	}
	return time.Since(s.staleSince).Seconds()
}

// Get returns one provider.
func (s *ProviderSet) Get(name string) (Provider, bool) {
	if s == nil {
		return Provider{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.providers[name]
	return p, ok
}

// All returns the providers sorted by name.
func (s *ProviderSet) All() []Provider {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Provider, 0, len(s.providers))
	for _, p := range s.providers {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func providerSleep(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
