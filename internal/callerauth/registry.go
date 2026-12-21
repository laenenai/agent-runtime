package callerauth

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// Registry is the verifier's view of every caller: its public keys by kid and
// the handlers ("Service/Handler") it may call. A key belongs to exactly one
// caller, so a leaked key of one role cannot sign for another.
type Registry struct {
	callers map[Role]entry
}

type entry struct {
	keys  map[string]ed25519.PublicKey
	allow map[string]bool
}

// RegistryDoc is the registry's configuration format:
//
//	{"callers": {
//	  "apigw": {"keys": {"<kid>": "<base64url Ed25519 public key>"},
//	            "allow": ["RunSignals/Transition"]},
//	  "runtime-internal": {...},
//	  "bridge": {"keys": {...}, "allow": ["SandboxGate/DeliverResult"]}}}
//
// A caller may have at most two keys (rotation), every caller must be a known
// role, and a kid may appear under one caller only.
type RegistryDoc struct {
	Callers map[string]CallerDoc `json:"callers"`
}

// CallerDoc is one caller's entry.
type CallerDoc struct {
	Keys  map[string]string `json:"keys"`
	Allow []string          `json:"allow"`
}

// ParseRegistry decodes and validates a registry document. Unknown fields are
// refused, so a typo cannot silently drop a restriction.
func ParseRegistry(raw []byte) (*Registry, error) {
	var doc RegistryDoc
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("callerauth: registry: %w", err)
	}
	return NewRegistry(doc)
}

// NewRegistry validates doc and builds the registry.
func NewRegistry(doc RegistryDoc) (*Registry, error) {
	r := &Registry{callers: make(map[Role]entry, len(doc.Callers))}
	kidOwner := map[string]Role{}
	for name, c := range doc.Callers {
		role := Role(name)
		if !role.Valid() {
			return nil, errors.New("callerauth: registry names an unknown caller")
		}
		if len(c.Keys) == 0 {
			return nil, fmt.Errorf("callerauth: registry: caller %s has no key", role)
		}
		if len(c.Keys) > MaxKeysPerCaller {
			return nil, fmt.Errorf("callerauth: registry: caller %s has more than %d keys", role, MaxKeysPerCaller)
		}
		e := entry{keys: map[string]ed25519.PublicKey{}, allow: map[string]bool{}}
		for kid, x := range c.Keys {
			if !kidPattern.MatchString(kid) {
				return nil, fmt.Errorf("callerauth: registry: caller %s has an invalid key id", role)
			}
			if owner, seen := kidOwner[kid]; seen && owner != role {
				return nil, errors.New("callerauth: registry: a key id belongs to two callers")
			}
			kidOwner[kid] = role
			pub, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(x, "="))
			if err != nil || len(pub) != ed25519.PublicKeySize {
				return nil, fmt.Errorf("callerauth: registry: caller %s has a key that is not an Ed25519 public key", role)
			}
			e.keys[kid] = ed25519.PublicKey(pub)
		}
		for _, aud := range c.Allow {
			if !ValidAudience(aud) {
				return nil, fmt.Errorf("callerauth: registry: caller %s allows a name that is not Service/Handler", role)
			}
			e.allow[aud] = true
		}
		r.callers[role] = e
	}
	// The same public key under two callers would let one sign for the other.
	seen := map[string]Role{}
	for role, e := range r.callers {
		for _, pub := range e.keys {
			if owner, dup := seen[string(pub)]; dup && owner != role {
				return nil, errors.New("callerauth: registry: two callers share a key")
			}
			seen[string(pub)] = role
		}
	}
	return r, nil
}

// Empty reports whether the registry lists no caller.
func (r *Registry) Empty() bool { return r == nil || len(r.callers) == 0 }

// Callers lists the configured callers in a stable order.
func (r *Registry) Callers() []Role {
	if r == nil {
		return nil
	}
	out := make([]Role, 0, len(r.callers))
	for role := range r.callers {
		out = append(out, role)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// Allows reports whether caller is listed for aud.
func (r *Registry) Allows(caller Role, aud string) bool {
	if r == nil {
		return false
	}
	e, ok := r.callers[caller]
	return ok && e.allow[aud]
}

// Allowed lists the handlers ("Service/Handler") caller is listed for, in a
// stable order; none for a caller the registry does not name. The runtime's
// start-up check uses it to refuse a pair outside a role's permitted set.
func (r *Registry) Allowed(caller Role) []string {
	if r == nil {
		return nil
	}
	e, ok := r.callers[caller]
	if !ok {
		return nil
	}
	out := make([]string, 0, len(e.allow))
	for aud := range e.allow {
		out = append(out, aud)
	}
	sort.Strings(out)
	return out
}

// EncodePublicKey is the registry form of a public key.
func EncodePublicKey(pub ed25519.PublicKey) string {
	return base64.RawURLEncoding.EncodeToString(pub)
}
