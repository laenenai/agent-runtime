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
	got := hex.EncodeToString(sum[:])
	for _, admin := range admins {
		pin := strings.ToLower(strings.ReplaceAll(admin.ClientCertSHA256, ":", ""))
		if subtle.ConstantTimeCompare([]byte(got), []byte(pin)) != 1 {
			continue
		}
		grants := make(map[string][]config.Role, len(admin.Grants))
		for app, roles := range admin.Grants {
			grants[app] = append([]config.Role(nil), roles...)
		}
		return Principal{Admin: admin.Name, grants: grants}, true
	}
	return Principal{}, false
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
