package core

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
)

// AppKey returns the app key of an issuer (README §12d.2): "ap_" followed by
// the first 32 lowercase hex characters of SHA-256 over the length-prefixed
// domain and issuer.
func AppKey(iss string) string {
	return deriveKey("ap_", "issuer", iss)
}

// TenancyKey returns the tenancy key of an issuer and tenant (README §12d.2):
// "tn_" followed by the first 32 lowercase hex characters of SHA-256 over the
// length-prefixed domain, issuer and tenant.
func TenancyKey(iss, tenant string) string {
	return deriveKey("tn_", "tenant", iss, tenant)
}

// PersonKey returns the person key of a tenancy key and subject (README
// §12d.2): "ps_" followed by the first 32 lowercase hex characters of SHA-256
// over the length-prefixed domain, tenancy key and subject. tk enters as its
// full "tn_..." string.
func PersonKey(tk, sub string) string {
	return deriveKey("ps_", "person", tk, sub)
}

func deriveKey(prefix, domain string, parts ...string) string {
	h := sha256.New()
	var length [4]byte
	write := func(s string) {
		binary.BigEndian.PutUint32(length[:], uint32(len(s))) //nolint:gosec // the length prefix is uint32 by definition; identifiers are bounded
		h.Write(length[:])
		h.Write([]byte(s))
	}
	write(domain)
	for _, p := range parts {
		write(p)
	}
	return prefix + hex.EncodeToString(h.Sum(nil))[:32]
}
