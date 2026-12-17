// Package tenancy derives the opaque keys the runtime uses to address a
// tenant's data. A key is derived from the verified issuer and the tenant id,
// never from the tenant id alone, so two apps that happen to use the same
// tenant id never share a Restate key, NATS subject, bucket or KEK.
//
// Invariant: the raw tenant id and the issuer never become an address
// themselves. Every address builder takes a Key produced by KeyFor, or read
// back from storage through ParseKey, which refuses anything that is not a
// well-formed key.
package tenancy

import (
	"crypto/sha256"
	"encoding/hex"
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

// Key is an opaque tenant address derived from (issuer, tenant).
type Key string

// String returns the key in its wire form.
func (k Key) String() string { return string(k) }

// KeyFor derives the tenant key for a verified issuer and tenant id.
func KeyFor(iss, tenant string) Key {
	return Key(derive("tenant", iss, tenant))
}

// ParseKey validates a key read back from storage. It accepts only
// ^tn_[0-9a-f]{32}$.
func ParseKey(s string) (Key, error) {
	if !keyPattern.MatchString(s) {
		return "", ErrInvalidKey
	}
	return Key(s), nil
}

// IssuerKey is an opaque address for an issuer entry.
type IssuerKey string

// String returns the issuer key in its wire form.
func (k IssuerKey) String() string { return string(k) }

// IssuerKeyFor derives an issuer key from a verified issuer.
func IssuerKeyFor(iss string) IssuerKey {
	return IssuerKey(derive("issuer", iss))
}

// ParseIssuerKey validates an issuer key read back from storage. It accepts
// only ^ap_[0-9a-f]{32}$.
func ParseIssuerKey(s string) (IssuerKey, error) {
	if !issuerKeyPattern.MatchString(s) {
		return "", ErrInvalidKey
	}
	return IssuerKey(s), nil
}

func derive(domain string, parts ...string) string {
	h := sha256.New()
	h.Write([]byte(domain))
	for _, p := range parts {
		h.Write([]byte{0})
		h.Write([]byte(p))
	}
	return domainPrefix(domain) + hex.EncodeToString(h.Sum(nil))[:32]
}

func domainPrefix(domain string) string {
	if domain == "tenant" {
		return "tn_"
	}
	return "ap_"
}
