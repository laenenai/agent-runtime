// Package authn holds the runtime's token replay cache and the claims types
// its callers share (design §17a).
//
// E-6 removed the run-token verifier this package once had: no code path
// accepts a run token anymore, so the claims types remain only where callers
// still construct them — the tool tokens the runtime mints for a run's own
// tool calls (internal/toolauth), the MCP tool gateway, and the tests that
// prove a run token is refused. The replay cache is still the one-use guard
// for every App-signed token the gateway verifies: a watch, message or
// approval token's jti is recorded when it is accepted, so a captured token
// cannot be presented twice, also at a second gateway replica.
//
// Invariant: no method here logs or returns a skill's URL. Skill URLs are
// bearer credentials (design §9).
package authn

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"time"
)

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

// SkillRef is one skill a run allows, as the app approved it. Hash is the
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

// RunClaims is the identity one run token carried. E-6 removed every path that
// verified a run token, so this is now the shared shape the runtime's own
// tool tokens (internal/toolauth) embed and the tests that prove a run token is
// refused construct. Nothing the runtime serves trusts one.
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
	// ExpiresAt and IssuedAt are the token's exp and iat.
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
