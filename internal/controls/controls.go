// Package controls owns the kill-switch control source: the key scheme of the
// NATS KV bucket "controls", the precedence rules over its values, and a
// watcher that keeps a live snapshot of every switch.
//
// A switch only ever takes capability away. There is no "allow" value, so a
// tenant switch can never re-enable something a global switch stopped, and an
// expired switch (Until in the past) has no effect at all.
//
// Only the API gateway's ControlService writes to the bucket. Every other
// process, including everything in this package, is a reader. Keys are built
// only through Key, from a tenancy.Key derived from the verified issuer, and
// the rest is escaped so that a name with dots, slashes or unicode still obeys
// NATS token rules. A raw tenant id is never a key segment.
package controls

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// Kind is the sort of capability a switch stops.
type Kind string

// The kinds of switch. Their values are the tokens used inside KV keys and
// are therefore a wire contract.
const (
	KindTool  Kind = "tool"
	KindSkill Kind = "skill"
	KindModel Kind = "model"
	KindRuns  Kind = "runs"
)

// ErrInvalidKey is returned when a switch key cannot be built or parsed.
var ErrInvalidKey = errors.New("controls: invalid key")

// Switch is one operator stop. Tenant is empty for a global switch, and the
// tenant key's wire form for a tenant switch. Kind, Name and Tenant are carried
// in the KV key, not in the stored value; the JSON tags mirror the value
// documented in the kill-switch design (§3.3).
//
// App carries an app-signed stop the watcher observed when it is non-nil. Such
// an event is not an operator switch and never enters Snapshot; Subscribe
// delivers it so the runtime can deny pending approvals the stop covers.
type Switch struct {
	Kind   Kind       `json:"-"`
	Name   string     `json:"-"`
	Tenant string     `json:"-"`
	State  string     `json:"state"`
	Reason string     `json:"reason"`
	By     string     `json:"by"`
	At     time.Time  `json:"at"`
	Until  *time.Time `json:"until,omitempty"`
	App    *AppStop   `json:"-"`
}

// AppStop is one app-signed stop record as the watcher observed it. Kind, Name,
// Hash and Space are the decoded target fields; Tenant is the tenant key the
// record is scoped to.
type AppStop struct {
	Tenant          tenancy.Key
	Kind            string
	Name            string
	Hash            string
	Space           string
	Reason          string
	Seq             uint64
	Decided         int64
	DurationSeconds int64
}

// Key builds the KV key for a switch: "global.<kind>.<name>" for a global
// switch, "tenant.<tenant key>.<kind>.<name>" for a tenant one. Runs have no
// name, so their keys are "global.runs" and "tenant.<tenant key>.runs".
//
// A zero tenancy.Key is the global scope. A tenant switch is built only from a
// key derived from the verified issuer, never from a raw tenant id, so two
// apps with the same tenant id never share a switch.
func Key(kind Kind, name string, k tenancy.Key) (string, error) {
	if !kind.valid() {
		return "", fmt.Errorf("%w: unknown kind %q", ErrInvalidKey, kind)
	}
	if kind == KindRuns {
		if name != "" {
			return "", fmt.Errorf("%w: runs has no name", ErrInvalidKey)
		}
	} else if name == "" {
		return "", fmt.Errorf("%w: empty name for %s", ErrInvalidKey, kind)
	}

	var b strings.Builder
	if k.IsZero() {
		b.WriteString("global")
	} else {
		b.WriteString("tenant.")
		b.WriteString(k.String())
	}
	b.WriteByte('.')
	b.WriteString(string(kind))
	if kind != KindRuns {
		b.WriteByte('.')
		b.WriteString(escapeName(name))
	}
	return b.String(), nil
}

// ParseKey is the inverse of Key. It rejects a key that Key could not have
// produced, including a tenant segment that is not a well-formed tenant key or
// a malformed escape. The returned key is the zero value for a global switch.
func ParseKey(key string) (kind Kind, name string, k tenancy.Key, err error) {
	parts := strings.Split(key, ".")
	switch parts[0] {
	case "global":
		switch len(parts) {
		case 2:
			if Kind(parts[1]) != KindRuns {
				break
			}
			return KindRuns, "", tenancy.Key{}, nil
		case 3:
			kind = Kind(parts[1])
			if !kind.valid() || kind == KindRuns {
				break
			}
			name, err = unescapeName(parts[2])
			if err != nil {
				return "", "", tenancy.Key{}, err
			}
			if name == "" {
				break
			}
			return kind, name, tenancy.Key{}, nil
		}
	case "tenant":
		if len(parts) < 3 {
			break
		}
		tenantKey, parseErr := tenancy.ParseKey(parts[1])
		if parseErr != nil {
			return "", "", tenancy.Key{}, fmt.Errorf("controls: key tenant: %w", parseErr)
		}
		switch len(parts) {
		case 3:
			if Kind(parts[2]) != KindRuns {
				break
			}
			return KindRuns, "", tenantKey, nil
		case 4:
			kind = Kind(parts[2])
			if !kind.valid() || kind == KindRuns {
				break
			}
			name, err = unescapeName(parts[3])
			if err != nil {
				return "", "", tenancy.Key{}, err
			}
			if name == "" {
				break
			}
			return kind, name, tenantKey, nil
		}
	}
	return "", "", tenancy.Key{}, fmt.Errorf("%w: %q", ErrInvalidKey, key)
}

// Snapshot is an immutable view of the control switches at one instant. Its
// zero value holds no switches. failedTenants records tenants whose app-control
// records are undecodable; every stop check for such a tenant fails closed.
type Snapshot struct {
	switches      map[string]Switch
	failedTenants map[string]bool
}

// Stopped reports whether kind/name is stopped for the tenant addressed by k at
// now. It is true when either the global switch or that tenant's switch exists
// and has not expired; the global switch is returned when both exist. A tenant
// switch can never override a global one. A zero k means the global scope only.
func (s Snapshot) Stopped(kind Kind, name string, k tenancy.Key, now time.Time) (Switch, bool) {
	if sw, ok := s.lookup(kind, name, tenancy.Key{}); ok && !sw.expired(now) {
		return sw, true
	}
	if !k.IsZero() {
		if s.failedTenants[k.String()] {
			return Switch{Kind: kind, Name: name, Tenant: k.String(), State: "stopped", Reason: "record undecodable"}, true
		}
		if sw, ok := s.lookup(kind, name, k); ok && !sw.expired(now) {
			return sw, true
		}
	}
	return Switch{}, false
}

// RunsStopped reports whether every run of the tenant addressed by k is stopped
// at now.
func (s Snapshot) RunsStopped(k tenancy.Key, now time.Time) (Switch, bool) {
	return s.Stopped(KindRuns, "", k, now)
}

// Active returns the switches in force at now for the tenant addressed by k:
// every global one plus that tenant's own. Expired switches are omitted. The
// result is sorted by scope, kind and name.
func (s Snapshot) Active(k tenancy.Key, now time.Time) []Switch {
	out := make([]Switch, 0, len(s.switches))
	for _, sw := range s.All(now) {
		if sw.Tenant != "" && sw.Tenant != k.String() {
			continue
		}
		out = append(out, sw)
	}
	return out
}

// All returns every switch in force at now, across all tenants and globally.
// Expired switches are omitted. It is what a component that enforces a switch
// for every tenant at once reads, such as agentgateway's deny list; a
// per-tenant reader uses Active.
func (s Snapshot) All(now time.Time) []Switch {
	out := make([]Switch, 0, len(s.switches))
	for key, sw := range s.switches {
		kind, name, k, err := ParseKey(key)
		if err != nil {
			continue
		}
		if sw.expired(now) {
			continue
		}
		sw.Kind, sw.Name, sw.Tenant = kind, name, k.String()
		out = append(out, sw)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Tenant != out[j].Tenant {
			return out[i].Tenant < out[j].Tenant
		}
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func (s Snapshot) lookup(kind Kind, name string, k tenancy.Key) (Switch, bool) {
	key, err := Key(kind, name, k)
	if err != nil {
		return Switch{}, false
	}
	sw, ok := s.switches[key]
	if ok {
		sw.Kind, sw.Name, sw.Tenant = kind, name, k.String()
	}
	return sw, ok
}

func (sw Switch) expired(now time.Time) bool {
	return sw.Until != nil && !now.Before(*sw.Until)
}

func (k Kind) valid() bool {
	switch k {
	case KindTool, KindSkill, KindModel, KindRuns:
		return true
	default:
		return false
	}
}

const hexDigits = "0123456789abcdef"

// escapeName turns any byte outside [A-Za-z0-9-] into "_xHH" (lowercase hex).
// Underscore is escaped too, so a literal "_x" in a name can never be mistaken
// for an escape and decoding is unambiguous.
func escapeName(name string) string {
	var b strings.Builder
	b.Grow(len(name))
	for i := 0; i < len(name); i++ {
		c := name[i]
		if isNameByte(c) {
			b.WriteByte(c)
			continue
		}
		b.WriteString("_x")
		b.WriteByte(hexDigits[c>>4])
		b.WriteByte(hexDigits[c&0x0f])
	}
	return b.String()
}

func unescapeName(name string) (string, error) {
	var b strings.Builder
	b.Grow(len(name))
	for i := 0; i < len(name); {
		c := name[i]
		if c != '_' {
			if !isNameByte(c) {
				return "", fmt.Errorf("%w: unexpected byte %q", ErrInvalidKey, c)
			}
			b.WriteByte(c)
			i++
			continue
		}
		if i+3 >= len(name) || name[i+1] != 'x' {
			return "", fmt.Errorf("%w: malformed escape", ErrInvalidKey)
		}
		hi, ok := hexValue(name[i+2])
		if !ok {
			return "", fmt.Errorf("%w: malformed escape", ErrInvalidKey)
		}
		lo, ok := hexValue(name[i+3])
		if !ok {
			return "", fmt.Errorf("%w: malformed escape", ErrInvalidKey)
		}
		b.WriteByte(hi<<4 | lo)
		i += 4
	}
	return b.String(), nil
}

func isNameByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-'
}

func hexValue(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	default:
		return 0, false
	}
}
