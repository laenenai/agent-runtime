package toolgw

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
)

// KVProviders is the NATS KV bucket that holds one record per tool provider.
const KVProviders = "tool_providers"

// LocalApp is the grant name for runs that belong to no app (the runtime's own
// CLI and dev runs).
const LocalApp = "local"

// AuthMode says what credential toolgw presents upstream.
type AuthMode string

// The auth modes T2 needs. The remaining modes arrive in T3b.
const (
	AuthNone         AuthMode = "none"
	AuthRuntimeToken AuthMode = "runtime_token"
)

// Auth is a provider's upstream credential configuration. The secret itself
// never appears in the record: only a reference to where it is read from.
type Auth struct {
	Mode AuthMode `yaml:"mode" json:"mode"`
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

// Provider is one configured MCP server.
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
	Grants           []Grant               `yaml:"grants,omitempty" json:"grants,omitempty"`
	Dev              bool                  `yaml:"dev,omitempty" json:"dev,omitempty"`
}

const (
	defaultTimeout          = 30 * time.Second
	defaultMaxResponseBytes = 256 << 10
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
	js jetstream.JetStream

	mu         sync.RWMutex
	providers  map[string]Provider
	staleSince time.Time

	readyOnce sync.Once
	ready     chan struct{}
	changed   func(string)
}

// WatchProviders starts a watcher on the providers bucket. changed is called
// after each applied change. A record that does not decode is dropped (fail
// closed: its tools disappear). It waits for the first complete snapshot.
func WatchProviders(ctx context.Context, js jetstream.JetStream, changed func(name string)) (*ProviderSet, error) {
	if js == nil {
		return nil, errors.New("toolgw: nil JetStream")
	}
	opCtx, cancel := context.WithTimeout(ctx, providersAPITimeout)
	defer cancel()
	if _, err := js.KeyValue(opCtx, KVProviders); err != nil {
		return nil, fmt.Errorf("toolgw: open kv %s: %w", KVProviders, err)
	}
	s := &ProviderSet{
		js:        js,
		providers: make(map[string]Provider),
		ready:     make(chan struct{}),
		changed:   changed,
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
	nc := s.js.Conn()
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
			var p Provider
			if err := json.Unmarshal(entry.Value(), &p); err != nil || p.Name != name || p.Name == "" {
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
