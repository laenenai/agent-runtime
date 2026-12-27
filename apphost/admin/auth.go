package admin

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"strings"
	"time"

	"github.com/laenenai/agent-runtime/apphost/config"
)

// Principal is the administrator identified by one pinned certificate leaf.
type Principal struct {
	Admin  string
	grants map[string][]config.Role
}

// Authenticate compares the SHA-256 of the exact leaf bytes with each
// configured pin in constant time, and refuses a certificate outside its
// validity interval.
func Authenticate(state *tls.ConnectionState, admins []config.Admin, now time.Time) (Principal, bool) {
	if state == nil || len(state.PeerCertificates) == 0 {
		return Principal{}, false
	}
	leaf := state.PeerCertificates[0]
	if leaf == nil || now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return Principal{}, false
	}
	sum := sha256.Sum256(leaf.Raw)
	// Every configured pin is compared, with no early exit and no branch on
	// the outcome, so response timing reveals neither whether a certificate
	// is pinned nor where its pin sits in the list. Pins are decoded to
	// fixed-length digests first; a malformed pin compares against an
	// all-zero digest and can never match (SHA-256 of a DER leaf is never
	// all zero, and ok gates it anyway). The decoding work depends only on
	// configuration, never on the peer.
	found, match := 0, 0
	for i, admin := range admins {
		var want [sha256.Size]byte
		decoded, err := hex.DecodeString(strings.ToLower(strings.ReplaceAll(admin.ClientCertSHA256, ":", "")))
		ok := 0
		if err == nil && len(decoded) == sha256.Size {
			copy(want[:], decoded)
			ok = 1
		}
		equal := subtle.ConstantTimeCompare(sum[:], want[:]) & ok
		match = subtle.ConstantTimeSelect(equal&(1-found), i, match)
		found |= equal
	}
	if found == 0 {
		return Principal{}, false
	}
	admin := admins[match]
	grants := make(map[string][]config.Role, len(admin.Grants))
	for app, roles := range admin.Grants {
		grants[app] = append([]config.Role(nil), roles...)
	}
	return Principal{Admin: admin.Name, grants: grants}, true
}

// Can reports whether p holds r on exactly app.
func (p Principal) Can(app string, r config.Role) bool {
	for _, granted := range p.grants[app] {
		if granted == r {
			return true
		}
	}
	return false
}
