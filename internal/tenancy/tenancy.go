// Package tenancy derives the opaque keys the runtime uses to address a
// tenant's data. A key is derived from the verified issuer and the tenant id,
// never from the tenant id alone, so two apps that happen to use the same
// tenant id never share a Restate key, NATS subject, bucket or KEK.
//
// Invariant: the raw tenant id and the issuer never become an address
// themselves. Every address builder takes a Key produced by KeyFor, or read
// back from storage through ParseKey, which refuses anything that is not a
// well-formed key. Key and IssuerKey have an unexported field, so a raw string
// cannot be converted into one outside this package. Every consumer must
// reject a zero Key (IsZero) rather than use it as an address.
package tenancy

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
)

// ErrInvalidKey is returned when a stored value is not a well-formed tenant
// or issuer key.
var ErrInvalidKey = errors.New("tenancy: invalid key")

var (
	keyPattern       = regexp.MustCompile(`^tn_[0-9a-f]{32}$`)
	issuerKeyPattern = regexp.MustCompile(`^ap_[0-9a-f]{32}$`)
)

// Key is an opaque tenant address derived from (issuer, tenant). Its zero
// value is invalid; consumers must reject it with IsZero.
type Key struct{ s string }

// String returns the key in its wire form.
func (k Key) String() string { return k.s }

// IsZero reports whether k is the invalid zero value.
func (k Key) IsZero() bool { return k.s == "" }

// MarshalJSON serializes the key as its wire string, so a durable value that
// carries a Key (a Restate input or event) keeps it across a round trip.
func (k Key) MarshalJSON() ([]byte, error) { return json.Marshal(k.s) }

// UnmarshalJSON parses a key read back from storage and refuses anything that
// is not a well-formed key.
func (k *Key) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	parsed, err := ParseKey(s)
	if err != nil {
		return err
	}
	*k = parsed
	return nil
}

// KeyFor derives the tenant key for a verified issuer and tenant id.
func KeyFor(iss, tenant string) Key {
	return Key{s: derive("tn_", "tenant", iss, tenant)}
}

// ParseKey validates a key read back from storage. It accepts only
// ^tn_[0-9a-f]{32}$.
func ParseKey(s string) (Key, error) {
	if !keyPattern.MatchString(s) {
		return Key{}, ErrInvalidKey
	}
	return Key{s: s}, nil
}

// IssuerKey is an opaque address for an issuer entry. Its zero value is
// invalid; consumers must reject it with IsZero.
type IssuerKey struct{ s string }

// String returns the issuer key in its wire form.
func (k IssuerKey) String() string { return k.s }

// IsZero reports whether k is the invalid zero value.
func (k IssuerKey) IsZero() bool { return k.s == "" }

// IssuerKeyFor derives an issuer key from a verified issuer.
func IssuerKeyFor(iss string) IssuerKey {
	return IssuerKey{s: derive("ap_", "issuer", iss)}
}

// ParseIssuerKey validates an issuer key read back from storage. It accepts
// only ^ap_[0-9a-f]{32}$.
func ParseIssuerKey(s string) (IssuerKey, error) {
	if !issuerKeyPattern.MatchString(s) {
		return IssuerKey{}, ErrInvalidKey
	}
	return IssuerKey{s: s}, nil
}

func derive(prefix, domain string, parts ...string) string {
	h := sha256.New()
	var length [4]byte
	write := func(s string) {
		binary.BigEndian.PutUint32(length[:], uint32(len(s))) //nolint:gosec // length prefix is uint32 by definition; issuer and tenant ids are bounded
		h.Write(length[:])
		h.Write([]byte(s))
	}
	write(domain)
	for _, p := range parts {
		write(p)
	}
	return prefix + hex.EncodeToString(h.Sum(nil))[:32]
}
